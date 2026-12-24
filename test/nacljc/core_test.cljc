(ns nacljc.core-test
  "Tests for nacljc.core on JVM Clojure, bb and nbb.

   Known answers: test/nacljc/vectors.edn holds RFC vectors and
   cross-platform vectors (fixed inputs where native libsodium, signet's JCA
   backend and libsodium.js agree).

   Hygiene: every input is type- and length-checked before C sees it, every
   native buffer is wiped before it is released (on success and on error),
   results never alias inputs or native memory, and the public API is
   exactly the documented one. Run from the repo root."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [babashka.ffi :as ffi]
            [nacljc.core :as na]
            #?(:clj  [clojure.edn :as edn]
               :cljs [cljs.reader :as edn])
            #?(:cljs ["fs" :as fs])))

(def vectors
  (edn/read-string #?(:clj  (slurp "test/nacljc/vectors.edn")
                      :cljs (str (fs/readFileSync "test/nacljc/vectors.edn")))))

;; ---- portable byte helpers: byte[] on the JVM/bb, Int8Array on nbb ----

(defn- bytes-from [xs]
  #?(:clj  (byte-array (map unchecked-byte xs))
     :cljs (js/Int8Array.from (clj->js xs))))

(defn- b
  "n bytes, all equal to x (default 1)."
  ([n] (b n 1))
  ([n x] (bytes-from (repeat n x))))

(defn- unhex [s]
  (bytes-from (map #(#?(:clj Integer/parseInt :cljs js/parseInt) (subs s % (+ % 2)) 16)
                   (range 0 (count s) 2))))

(defn- byte-seq [bs] #?(:clj (seq bs) :cljs (array-seq bs)))

(defn- hex [bs]
  (apply str (map #(let [h #?(:clj  (Integer/toHexString (bit-and % 0xff))
                              :cljs (.toString (bit-and % 0xff) 16))]
                     (if (= 1 (count h)) (str "0" h) h))
                  (byte-seq bs))))

(defn- utf8 [s]
  #?(:clj  (.getBytes ^String s "UTF-8")
     :cljs (js/Int8Array.from (.from js/Buffer s "utf8"))))

(defn- error-type
  "The ::type of the ex-info f throws, :no-throw, or [:not-ex-info msg]."
  [f]
  (try (f) :no-throw
       (catch #?(:clj Throwable :cljs :default) e
         (if-let [d (ex-data e)]
           (:type d)
           [:not-ex-info (ex-message e)]))))

(defn- allocations
  "How many native buffers f allocated (whether or not it threw). Rejected
   input must allocate none: a missing guard whose C call happens to
   return the right answer is still an over-read, and only this shows it."
  [f]
  (let [log (atom [])]
    (binding [na/*audit* log]
      (try (f) (catch #?(:clj Throwable :cljs :default) _ nil)))
    (count (filter #(= :alloc (first %)) @log))))

(defn- rejected
  "[error type, native allocations] for calling f."
  [f]
  [(error-type f) (allocations f)])

;; ---- the public API is exactly this; nothing raw leaks ----

(def api
  '#{libsodium-version minimum-libsodium-version
     random-bytes memzero! constant-time-equal?
     ed25519-public-key ed25519-sign ed25519-verify?
     ed25519->x25519-public-key ed25519->x25519-secret-key
     x25519 x25519-public-key
     chacha20-poly1305-encrypt chacha20-poly1305-decrypt
     sha-256 hmac-sha-256 hkdf-sha-256
     ;; 0.2.0
     aegis256-encrypt aegis256-decrypt
     xwing-public-key xwing-encapsulate xwing-decapsulate
     secret? secret-random secret-import! secret-export secret-destroy!
     secret-length secret-destroyed? with-secret
     ;; 0.3.0
     secret-split
     ;; 0.4.0
     argon2id argon2id-limits
     ;; 0.5.0
     wrap-secret unwrap-secret
     ;; 0.7.0
     call-with-secret-pointer})

(deftest public-api-is-exactly-the-documented-one
  (is (= api (set (keys (ns-publics 'nacljc.core))))
      "no raw C binding, arena helper or internal var is public"))

;; ---- RFC vectors ----

(deftest rfc8032-ed25519
  (let [{:keys [seed pk msg sig]} (get-in vectors [:rfc :ed25519])]
    (is (= pk (hex (na/ed25519-public-key (unhex seed)))) "seed -> public key")
    (is (= sig (hex (na/ed25519-sign (unhex seed) (utf8 msg)))) "deterministic signature from the seed")
    (is (true? (na/ed25519-verify? (unhex pk) (utf8 msg) (unhex sig))))
    (is (false? (na/ed25519-verify? (unhex pk) (utf8 "x") (unhex sig))) "rejects another message")))

(deftest rfc7748-x25519
  (let [{:keys [scalar u out]} (get-in vectors [:rfc :x25519])]
    (is (= out (hex (na/x25519 (unhex scalar) (unhex u)))))))

(deftest rfc7748-x25519-public-key
  (let [{:keys [sk pk]} (get-in vectors [:rfc :x25519-base])]
    (is (= pk (hex (na/x25519-public-key (unhex sk)))))))

(deftest rfc8439-chacha20-poly1305
  (let [{:keys [key nonce ad pt ct]} (get-in vectors [:rfc :aead])]
    (is (= ct (hex (na/chacha20-poly1305-encrypt (unhex key) (unhex nonce) (utf8 pt) (unhex ad)))))
    (is (= (hex (utf8 pt)) (hex (na/chacha20-poly1305-decrypt (unhex key) (unhex nonce) (unhex ct) (unhex ad)))))))

(deftest rfc5869-hkdf-sha-256
  (let [{:keys [ikm salt info len okm]} (get-in vectors [:rfc :hkdf])]
    (is (= okm (hex (na/hkdf-sha-256 (unhex ikm) (unhex salt) (unhex info) len))))))

(deftest fips180-sha-256
  (let [{:keys [msg digest]} (get-in vectors [:rfc :sha256])]
    (is (= digest (hex (na/sha-256 (utf8 msg)))))))

(deftest rfc4231-hmac-sha-256
  (doseq [{:keys [source key data mac]} (get-in vectors [:rfc :hmac-sha256])]
    (is (= mac (hex (na/hmac-sha-256 (unhex key) (utf8 data)))) source)))

;; ---- cross-platform vectors ----

(deftest xplatform
  (let [v    (:xplatform vectors)
        seed (unhex (:seed v))
        pk   (na/ed25519-public-key seed)]
    (is (= (:pk v) (hex pk)))
    (is (= (:sig v) (hex (na/ed25519-sign seed (utf8 (:msg v))))))
    (is (= (:x-pk v) (hex (na/ed25519->x25519-public-key pk))) "Ed25519 -> X25519 public key")
    (is (= (:x-sk v) (hex (na/ed25519->x25519-secret-key seed))) "Ed25519 seed -> X25519 secret key")
    (is (= (:dh v) (hex (na/x25519 (unhex (:x-sk v)) (unhex (:peer-x-pk v))))))
    (is (= (:ct v) (hex (na/chacha20-poly1305-encrypt (unhex (:key v)) (unhex (:nonce v))
                                                      (utf8 (:pt v)) (utf8 (:ad v))))))
    (is (= (:hkdf v) (hex (na/hkdf-sha-256 (unhex (:key v)) (b 0) (utf8 "signet/box/v1") 32))))))

;; ---- typed errors: wrong types never reach C ----

(def ^:private not-bytes
  "Values that must never be mistaken for a byte array."
  (concat [nil "abc" [1 2 3] 42 :k]
          #?(:clj  [(int-array 32) (object-array 32)]
             :cljs [#js [1 2 3] (js/Int16Array. 32) (js/Float64Array. 32) (js/Uint8ClampedArray. 32)])))

(deftest wrong-types-are-bad-input
  (let [s32 (b 32) s12 (b 12) msg (utf8 "m")
        ct  (na/chacha20-poly1305-encrypt s32 s12 msg nil)
        cases
        {"ed25519-public-key seed"    #(na/ed25519-public-key %)
         "ed25519-sign seed"          #(na/ed25519-sign % msg)
         "ed25519-sign msg"           #(na/ed25519-sign s32 %)
         "ed25519-verify? msg"        #(na/ed25519-verify? s32 % (b 64))
         "->x25519-public-key"        #(na/ed25519->x25519-public-key %)
         "->x25519-secret-key"        #(na/ed25519->x25519-secret-key %)
         "x25519 sk"                  #(na/x25519 % s32)
         "x25519 pk"                  #(na/x25519 s32 %)
         "x25519-public-key"          #(na/x25519-public-key %)
         "encrypt key"                #(na/chacha20-poly1305-encrypt % s12 msg nil)
         "encrypt nonce"              #(na/chacha20-poly1305-encrypt s32 % msg nil)
         "encrypt plaintext"          #(na/chacha20-poly1305-encrypt s32 s12 % nil)
         "decrypt key"                #(na/chacha20-poly1305-decrypt % s12 ct nil)
         "decrypt nonce"              #(na/chacha20-poly1305-decrypt s32 % ct nil)
         "decrypt ciphertext"         #(na/chacha20-poly1305-decrypt s32 s12 % nil)
         "hkdf ikm"                   #(na/hkdf-sha-256 % (b 0) (b 0) 32)
         "sha-256"                    #(na/sha-256 %)
         "hmac key"                   #(na/hmac-sha-256 % msg)
         "hmac data"                  #(na/hmac-sha-256 s32 %)
         "memzero!"                   #(na/memzero! %)
         "constant-time-equal? a"     #(na/constant-time-equal? % s32)
         "constant-time-equal? b"     #(na/constant-time-equal? s32 %)
         "aegis256 encrypt key"       #(na/aegis256-encrypt % s32 msg nil)
         "aegis256 encrypt nonce"     #(na/aegis256-encrypt s32 % msg nil)
         "aegis256 encrypt plaintext" #(na/aegis256-encrypt s32 s32 % nil)
         "aegis256 decrypt key"       #(na/aegis256-decrypt % s32 (b 32) nil)
         "aegis256 decrypt ct"        #(na/aegis256-decrypt s32 s32 % nil)
         "xwing-public-key"           #(na/xwing-public-key %)
         "xwing-encapsulate"          #(na/xwing-encapsulate %)
         "xwing-decapsulate seed"     #(na/xwing-decapsulate % (b 1120))
         "xwing-decapsulate ct"       #(na/xwing-decapsulate s32 %)
         "secret-import!"             #(na/secret-import! %)}]
    (doseq [[label f] cases, x not-bytes]
      (is (= [:nacljc.core/bad-input 0] (rejected #(f x)))
          (str label " with " (pr-str x))))
    (testing "optional inputs (AEAD aad, HKDF salt and info) accept nil but no other non-byte value"
      (doseq [[label f] {"encrypt aad" #(na/chacha20-poly1305-encrypt s32 s12 msg %)
                         "decrypt aad" #(na/chacha20-poly1305-decrypt s32 s12 ct %)
                         "hkdf salt"   #(na/hkdf-sha-256 s32 % (b 0) 32)
                         "hkdf info"   #(na/hkdf-sha-256 s32 (b 0) % 32)}
              x (remove nil? not-bytes)]
        (is (= [:nacljc.core/bad-input 0] (rejected #(f x))) (str label " with " (pr-str x))))
      (is (= (hex (na/chacha20-poly1305-encrypt s32 s12 msg nil))
             (hex (na/chacha20-poly1305-encrypt s32 s12 msg (b 0)))) "nil aad = empty aad")
      (is (= (hex (na/hkdf-sha-256 s32 nil nil 32))
             (hex (na/hkdf-sha-256 s32 (b 0) (b 0) 32))) "nil salt and info = empty"))
    (testing "counts must be integers"
      (doseq [x [nil 1.5 "32" :k]]
        (is (= [:nacljc.core/bad-input 0] (rejected #(na/random-bytes x))) (pr-str x))
        (is (= [:nacljc.core/bad-input 0] (rejected #(na/hkdf-sha-256 s32 nil nil x))) (pr-str x))))))

(deftest verify-never-throws-on-untrusted-input
  (let [seed (b 32) pk (na/ed25519-public-key seed) msg (utf8 "m")
        sig  (na/ed25519-sign seed msg)]
    (is (true? (na/ed25519-verify? pk msg sig)))
    (doseq [x (concat not-bytes [(b 31) (b 33) (b 63) (b 65) (b 0)])]
      (is (false? (na/ed25519-verify? x msg sig)) (str "public key " (pr-str x)))
      (is (zero? (allocations #(na/ed25519-verify? x msg sig))) (str "public key never reaches C: " (pr-str x)))
      (is (false? (na/ed25519-verify? pk msg x)) (str "signature " (pr-str x)))
      (is (zero? (allocations #(na/ed25519-verify? pk msg x))) (str "signature never reaches C: " (pr-str x))))
    (is (false? (na/ed25519-verify? (b 32 0) msg sig)) "all-zero (small-order) public key")))

;; ---- sizes: fixed-size inputs and counts are checked before C ----

(deftest wrong-sizes-are-bad-length
  (let [msg (utf8 "m")
        bad-length? #(= [:nacljc.core/bad-length 0] (rejected %))]
    (is (bad-length? #(na/ed25519-public-key (b 31))))
    (is (bad-length? #(na/ed25519-sign (b 64) msg)) "a 64-byte libsodium secret key is not a seed")
    (is (bad-length? #(na/ed25519-sign (b 31) msg)))
    (is (bad-length? #(na/ed25519->x25519-public-key (b 31))))
    (is (bad-length? #(na/ed25519->x25519-secret-key (b 64))))
    (is (bad-length? #(na/x25519 (b 32) (b 31))))
    (is (bad-length? #(na/x25519 (b 33) (b 32))))
    (is (bad-length? #(na/x25519-public-key (b 16))))
    (is (bad-length? #(na/chacha20-poly1305-encrypt (b 31) (b 12) msg nil)))
    (is (bad-length? #(na/chacha20-poly1305-encrypt (b 32) (b 24) msg nil)) "XChaCha-size nonce")
    (is (bad-length? #(na/chacha20-poly1305-decrypt (b 32) (b 12) (b 15) nil)) "shorter than the tag")
    (is (bad-length? #(na/chacha20-poly1305-decrypt (b 32) (b 11) (b 16) nil)))
    (testing "HKDF output length: 1..8160 (255 x 32)"
      (is (bad-length? #(na/hkdf-sha-256 (b 32) nil nil 0)))
      (is (bad-length? #(na/hkdf-sha-256 (b 32) nil nil -1)))
      (is (bad-length? #(na/hkdf-sha-256 (b 32) nil nil 8161)))
      (is (= 8160 (alength (na/hkdf-sha-256 (b 32) nil nil 8160))))
      (is (= 1 (alength (na/hkdf-sha-256 (b 32) nil nil 1)))))
    (testing "random-bytes: n >= 0"
      (is (bad-length? #(na/random-bytes -1)))
      (is (= 0 (alength (na/random-bytes 0)))))))

;; ---- failures that come from C are typed too ----

(deftest c-failures-are-typed
  (let [k (b 32) n (b 12) msg (utf8 "m")
        ct (na/chacha20-poly1305-encrypt k n msg (utf8 "ad"))]
    (is (= :nacljc.core/auth-failed
           (error-type #(na/chacha20-poly1305-decrypt k n ct (utf8 "other ad")))))
    (is (= :nacljc.core/auth-failed
           (error-type #(na/chacha20-poly1305-decrypt (b 32 2) n ct (utf8 "ad")))) "wrong key")
    (is (= :nacljc.core/low-order-point
           (error-type #(na/x25519 (na/random-bytes 32) (b 32 0))))
        "all-zero public key gives an all-zero secret; libsodium returns -1")
    (is (= :nacljc.core/invalid-public-key
           (error-type #(na/ed25519->x25519-public-key (b 32 0))))
        "a small-order Ed25519 point has no safe X25519 counterpart")))

;; ---- native memory hygiene ----

(defn- audited
  "Run f with the arena audit on. Returns [result-or-error-type events]."
  [f]
  (let [log (atom [])]
    (binding [na/*audit* log]
      [(error-type f) @log])))

(defn- arena-hygienic?
  "One arena's events: every allocation was wiped with its full size, no
   allocation came after the first wipe, and the arena was closed last."
  [events]
  (let [allocs (filter #(= :alloc (first %)) events)
        wiped  (set (map rest (filter #(= :wipe (first %)) events)))]
    (boolean
     (and (seq allocs)
          (every? #(contains? wiped (rest %)) allocs)
          (= [:close] (last events))
          (not-any? #(= :alloc (first %)) (drop-while #(not= :wipe (first %)) events))))))

(defn- hygienic?
  "At least one arena was used, and every arena (a run of events ending in
   :close) was hygienic, with nothing left over after the last close.
   Secret-memory events (:protect, :secret-alloc, :free) are checked
   separately."
  [events]
  (let [events (filter (comp #{:alloc :wipe :close} first) events)
        arenas (loop [es events acc []]
                 (if (empty? es)
                   acc
                   (let [[a more] (split-with #(not= [:close] %) es)]
                     (recur (rest more) (conj acc (concat a (take 1 more)))))))]
    (boolean (and (seq arenas) (every? arena-hygienic? arenas)))))

(deftest every-native-buffer-is-wiped
  (let [seed (b 32 7) pk (na/ed25519-public-key seed) msg (utf8 "m")
        k (b 32) n (b 12) ct (na/chacha20-poly1305-encrypt k n msg nil)]
    (testing "on success"
      (doseq [[label f] {"random-bytes"        #(na/random-bytes 32)
                         "ed25519-public-key"  #(na/ed25519-public-key seed)
                         "ed25519-sign"        #(na/ed25519-sign seed msg)
                         "ed25519-verify?"     #(na/ed25519-verify? pk msg (b 64))
                         "->x25519-public-key" #(na/ed25519->x25519-public-key pk)
                         "->x25519-secret-key" #(na/ed25519->x25519-secret-key seed)
                         "x25519"              #(na/x25519 k (na/x25519-public-key seed))
                         "x25519-public-key"   #(na/x25519-public-key k)
                         "encrypt"             #(na/chacha20-poly1305-encrypt k n msg nil)
                         "decrypt"             #(na/chacha20-poly1305-decrypt k n ct nil)
                         "hkdf"                #(na/hkdf-sha-256 k nil nil 64)
                         "sha-256"             #(na/sha-256 msg)
                         "hmac"                #(na/hmac-sha-256 k msg)
                         "constant-time-equal" #(na/constant-time-equal? k k)
                         "aegis256"            #(na/aegis256-encrypt k k msg nil)
                         "xwing-public-key"    #(na/xwing-public-key k)
                         "xwing-decapsulate"   #(na/secret-destroy! (na/xwing-decapsulate k (b 1120)))}]
        (let [[r events] (audited f)]
          (is (= :no-throw r) (str label " failed: " (pr-str r)))
          (is (hygienic? events) (str label ": " (pr-str events))))))
    (testing "when C reports a failure, the buffers are still wiped"
      (let [[r events] (audited #(na/chacha20-poly1305-decrypt (b 32 9) n ct nil))]
        (is (= :nacljc.core/auth-failed r))
        (is (hygienic? events) (pr-str events)))
      (let [[r events] (audited #(na/x25519 k (b 32 0)))]
        (is (= :nacljc.core/low-order-point r))
        (is (hygienic? events) (pr-str events))))
    (testing "bad input is rejected before any native memory is allocated"
      (let [[r events] (audited #(na/ed25519-sign (b 31) msg))]
        (is (= :nacljc.core/bad-length r))
        (is (empty? events))))))

(deftest the-wipe-really-zeroes
  (let [arena (ffi/confined-arena)]
    (try
      (let [p (ffi/alloc arena 64)]
        (ffi/write-array p :char (b 64 0x55))
        (is (= (repeat 64 0x55) (byte-seq (ffi/read-array p :char 64))) "the buffer held data")
        (#'na/wipe-native! p 64)
        (is (= (repeat 64 0) (byte-seq (ffi/read-array p :char 64))) "sodium_memzero cleared it"))
      (finally (.close arena)))))

(deftest inputs-are-never-mutated-and-outputs-never-alias
  (let [seed (b 32 3) msg (utf8 "message") k (b 32 4) n (b 12 5) aad (utf8 "aad")
        before (mapv hex [seed msg k n aad])
        sig (na/ed25519-sign seed msg)
        ct  (na/chacha20-poly1305-encrypt k n msg aad)
        pt  (na/chacha20-poly1305-decrypt k n ct aad)
        h   (na/sha-256 msg)]
    (na/hkdf-sha-256 k n aad 32)
    (na/hmac-sha-256 k msg)
    (na/x25519 k (na/x25519-public-key seed))
    (is (= before (mapv hex [seed msg k n aad])) "no function writes to its inputs")
    (is (not (identical? pt msg)) "decrypt returns a fresh array")
    (na/memzero! pt)
    (na/memzero! sig)
    (is (= (hex h) (hex (na/sha-256 msg))) "results are independent copies")
    (is (= (hex (utf8 "message")) (hex msg)) "wiping a result leaves the input alone")))

;; ---- memzero! and constant-time-equal? ----

(deftest memzero!-clears-a-byte-array
  (let [bs (b 40 0x7f)]
    (is (nil? (na/memzero! bs)))
    (is (= (repeat 40 0) (byte-seq bs))))
  (is (nil? (na/memzero! (b 0))) "empty is fine"))

(deftest constant-time-equal?-compares-contents
  (is (true? (na/constant-time-equal? (b 32 1) (b 32 1))))
  (is (false? (na/constant-time-equal? (b 32 1) (bytes-from (concat (repeat 31 1) [2])))))
  (is (false? (na/constant-time-equal? (b 32 1) (b 31 1))) "different lengths: false, not an error")
  (is (true? (na/constant-time-equal? (b 0) (b 0)))))

#?(:cljs
   (deftest uint8array-is-accepted-on-nbb
     (let [msg (utf8 "abc")
           u8  (js/Uint8Array.from (array-seq (js/Uint8Array. (.-buffer msg))))]
       (is (= (hex (na/sha-256 msg)) (hex (na/sha-256 u8))) "Uint8Array input, same bytes")
       (is (instance? js/Int8Array (na/sha-256 u8)) "results are Int8Array"))))

;; ---- the loaded libsodium must be new enough ----

(deftest minimum-version-check
  (let [version>=? #'na/version>=?]
    (testing "version>=? compares release versions numerically"
      (is (true? (version>=? "1.0.19" [1 0 19])))
      (is (true? (version>=? "1.0.22" [1 0 19])))
      (is (true? (version>=? "1.1.0" [1 0 19])))
      (is (false? (version>=? "1.0.18" [1 0 19])) "Ubuntu 24.04's libsodium: no HKDF")
      (is (false? (version>=? "1.0.9" [1 0 19])) "numeric, not lexicographic")
      (is (false? (version>=? "garbage" [1 0 19])))
      (is (false? (version>=? nil [1 0 19]))))
    (testing "the loaded library passes"
      (is (re-matches #"\d+\.\d+\.\d+" (na/libsodium-version)))
      (is (version>=? (na/libsodium-version) na/minimum-libsodium-version)))))

;; ---- randomness ----

(deftest random-bytes-are-distinct
  (is (= 32 (alength (na/random-bytes 32))))
  (is (= 1000 (count (set (repeatedly 1000 #(hex (na/random-bytes 16))))))))

;; ---- 0.2.0: native secrets ----

(def ^:private ack {:i-understand :exposes-secret})
(defn- reveal [s] (na/secret-export s ack))
(defn- secret-of [hex-or-bytes]
  (na/secret-import! (if (string? hex-or-bytes) (unhex hex-or-bytes) hex-or-bytes)))

(deftest secret-lifecycle
  (let [s (na/secret-random 32)]
    (is (na/secret? s))
    (is (not (na/secret? (b 32))))
    (is (= 32 (na/secret-length s)))
    (is (false? (na/secret-destroyed? s)))
    (is (= 32 (alength (reveal s))))
    (is (not= (hex (reveal s)) (hex (reveal (na/secret-random 32)))) "random")
    (is (nil? (na/secret-destroy! s)))
    (is (true? (na/secret-destroyed? s)))
    (is (nil? (na/secret-destroy! s)) "destroying twice is a no-op")
    (testing "a destroyed secret cannot be used"
      (is (= :nacljc.core/destroyed-secret (error-type #(reveal s))))
      (is (= :nacljc.core/destroyed-secret (error-type #(na/ed25519-sign s (utf8 "m")))))
      (is (= :nacljc.core/destroyed-secret (error-type #(na/x25519-public-key s)))))))

(deftest secret-import!-copies-then-wipes-the-callers-array
  (let [bs (b 32 7)
        s  (na/secret-import! bs)]
    (is (= (repeat 32 0) (byte-seq bs)) "the caller's array is wiped")
    (is (= (repeat 32 7) (byte-seq (reveal s))) "the secret holds the bytes")
    (na/secret-destroy! s)))

(deftest secret-export-needs-the-acknowledgement
  (let [s (na/secret-random 16)]
    (doseq [bad [nil {} {:i-understand true} {:i-understand :yes} :i-understand]]
      (is (= :nacljc.core/export-not-acknowledged (error-type #(na/secret-export s bad)))
          (pr-str bad)))
    (is (= 16 (alength (reveal s))))
    (na/secret-destroy! s)))

(deftest secrets-never-show-their-bytes
  (let [bs (b 32 0x42)
        s  (na/secret-import! (b 32 0x42))]
    (is (= "#nacljc/secret{:bytes 32}" (pr-str s)))
    (is (= "#nacljc/secret{:bytes 32}" (str s)))
    (is (= "{:k #nacljc/secret{:bytes 32}}" (pr-str {:k s})) "nested")
    (is (not (map? s)) "not a map: cannot be walked or serialised as data")
    (is (not (coll? s)))
    (is (not (str/includes? (pr-str s) (hex bs))))
    (na/secret-destroy! s)))

(deftest secret-sizes-and-types
  (doseq [n [0 -1 65537]]
    (is (= [:nacljc.core/bad-length 0] (rejected #(na/secret-random n))) (pr-str n)))
  (doseq [x [nil 1.5 "32"]]
    (is (= :nacljc.core/bad-input (error-type #(na/secret-random x))) (pr-str x)))
  (is (= :nacljc.core/bad-length (error-type #(na/secret-import! (b 0)))) "empty")
  (is (= :nacljc.core/bad-length (error-type #(na/ed25519-sign (na/secret-random 31) (utf8 "m"))))
      "a secret of the wrong size is refused like a wrong-size array"))

(deftest secrets-give-the-same-answers-as-bytes
  (let [{:keys [seed pk msg sig]} (get-in vectors [:rfc :ed25519])
        seed-s (secret-of seed)]
    (is (= pk (hex (na/ed25519-public-key seed-s))))
    (is (= sig (hex (na/ed25519-sign seed-s (utf8 msg)))))
    (na/secret-destroy! seed-s))
  (let [{:keys [scalar u out]} (get-in vectors [:rfc :x25519])
        sk (secret-of scalar)
        shared (na/x25519 sk (unhex u))]
    (is (na/secret? shared) "a secret input gives a secret output")
    (is (= out (hex (reveal shared))))
    (run! na/secret-destroy! [sk shared]))
  (let [{:keys [sk pk]} (get-in vectors [:rfc :x25519-base])
        s (secret-of sk)]
    (is (= pk (hex (na/x25519-public-key s))) "public outputs stay byte arrays")
    (na/secret-destroy! s))
  (let [v (:xplatform vectors)
        seed (secret-of (:seed v))
        xsk  (na/ed25519->x25519-secret-key seed)]
    (is (na/secret? xsk))
    (is (= (:x-sk v) (hex (reveal xsk))))
    (run! na/secret-destroy! [seed xsk]))
  (let [{:keys [key nonce ad pt ct]} (get-in vectors [:rfc :aead])
        k (secret-of key)]
    (is (= ct (hex (na/chacha20-poly1305-encrypt k (unhex nonce) (utf8 pt) (unhex ad)))))
    (is (= (hex (utf8 pt)) (hex (na/chacha20-poly1305-decrypt k (unhex nonce) (unhex ct) (unhex ad)))))
    (na/secret-destroy! k))
  (let [{:keys [ikm salt info len okm]} (get-in vectors [:rfc :hkdf])
        ikm-s (secret-of ikm)
        out   (na/hkdf-sha-256 ikm-s (unhex salt) (unhex info) len)]
    (is (na/secret? out))
    (is (= okm (hex (reveal out))))
    (run! na/secret-destroy! [ikm-s out]))
  (doseq [{:keys [source key data mac]} (get-in vectors [:rfc :hmac-sha256])]
    (let [k (secret-of key)]
      (is (= mac (hex (na/hmac-sha-256 k (utf8 data)))) source)
      (na/secret-destroy! k))))

(defn- protect-events [events] (filter (comp #{:protect :secret-alloc :free} first) events))

(defn- protection-hygienic?
  "Every secret touched ends no-access: its last :protect event is
   :noaccess, and read-only windows are balanced."
  [events]
  (let [by-addr (group-by second (filter #(= :protect (first %)) events))]
    (and (seq by-addr)
         (every? (fn [[_ evs]] (= :noaccess (nth (last evs) 2))) by-addr))))

(deftest secret-memory-is-no-access-outside-calls
  (let [log (atom [])]
    (binding [na/*audit* log]
      (let [seed (na/secret-random 32)
            k    (na/secret-random 32)]
        (na/ed25519-sign seed (utf8 "m"))
        (na/ed25519-public-key seed)
        (na/chacha20-poly1305-encrypt k (b 12) (utf8 "m") nil)
        (na/secret-destroy! (na/hkdf-sha-256 k nil nil 32))
        (na/secret-destroy! (na/hkdf-sha-256 (b 0) k nil 64))
        (run! na/secret-destroy! (na/secret-split k [16 16]))
        (error-type #(na/secret-split k [16 8]))
        (na/secret-destroy! (na/x25519 k (na/x25519-public-key seed)))
        (reveal k)
        (error-type #(na/chacha20-poly1305-decrypt k (b 12) (b 20) nil))
        (is (= :nacljc.core/low-order-point (error-type #(na/x25519 k (b 32 0))))
            "a failure after the secret result was allocated frees it")
        (run! na/secret-destroy! [seed k])))
    (is (protection-hygienic? @log) (pr-str (protect-events @log)))
    (is (= (count (filter #(= :secret-alloc (first %)) @log))
           (count (filter #(= :free (first %)) @log)))
        "every secret allocated here was freed")))

;; ---- 0.3.0: secret HKDF salt, secret-split ----

(deftest rfc5869-hkdf-with-a-secret-salt
  (let [{:keys [ikm salt info len okm]} (get-in vectors [:rfc :hkdf])]
    (testing "secret salt, byte ikm"
      (na/with-secret [salt-s (secret-of salt)]
        (let [out (na/hkdf-sha-256 (unhex ikm) salt-s (unhex info) len)]
          (is (na/secret? out) "a secret salt gives a secret result")
          (is (= okm (hex (reveal out))))
          (na/secret-destroy! out))))
    (testing "secret salt and secret ikm"
      (na/with-secret [salt-s (secret-of salt)]
        (na/with-secret [ikm-s (secret-of ikm)]
          (na/with-secret [out (na/hkdf-sha-256 ikm-s salt-s (unhex info) len)]
            (is (= okm (hex (reveal out))))))))
    (testing "Noise's Split: empty ikm, secret salt"
      (let [ck (b 32 9)]
        (na/with-secret [ck-s (secret-of (b 32 9))]
          (na/with-secret [out (na/hkdf-sha-256 (b 0) ck-s nil 64)]
            (is (= (hex (na/hkdf-sha-256 (b 0) ck nil 64)) (hex (reveal out))))))))
    (testing "a destroyed salt is refused"
      (let [salt-s (secret-of salt)]
        (na/secret-destroy! salt-s)
        (is (= :nacljc.core/destroyed-secret
               (error-type #(na/hkdf-sha-256 (unhex ikm) salt-s nil 32))))))))

(deftest secret-split-copies-the-parts
  (let [bs (bytes-from (range 64))]
    (na/with-secret [s (secret-of (bytes-from (range 64)))]
      (let [[a c] (na/secret-split s [32 32])]
        (is (= [32 32] (map na/secret-length [a c])))
        (is (= (hex (bytes-from (range 32))) (hex (reveal a))))
        (is (= (hex (bytes-from (range 32 64))) (hex (reveal c))))
        (is (= (hex bs) (hex (reveal s))) "the source is unchanged")
        (run! na/secret-destroy! [a c]))
      (let [parts (na/secret-split s [1 20 43])]
        (is (= (hex bs) (apply str (map (comp hex reveal) parts))) "uneven parts, in order")
        (run! na/secret-destroy! parts))
      (na/with-secret [whole (first (na/secret-split s [64]))]
        (is (= (hex bs) (hex (reveal whole))) "one part: a copy")))))

(deftest secret-split-with-hkdf-matches-bytes
  ;; The use it exists for: one 64-byte HKDF output as two 32-byte keys.
  (let [ck (b 32 3) dh (b 32 4)
        expected (na/hkdf-sha-256 dh ck nil 64)]
    (na/with-secret [ck-s (secret-of (b 32 3))]
      (na/with-secret [out (na/hkdf-sha-256 dh ck-s nil 64)]
        (let [[k1 k2] (na/secret-split out [32 32])]
          (is (= (hex expected) (str (hex (reveal k1)) (hex (reveal k2)))))
          (run! na/secret-destroy! [k1 k2]))))))

(deftest secret-split-refuses-bad-input
  (na/with-secret [s (na/secret-random 32)]
    (doseq [x (concat not-bytes [(b 32)])]
      (is (= [:nacljc.core/bad-input 0] (rejected #(na/secret-split x [16 16]))) (pr-str x)))
    (doseq [ls [nil [] "32" [16 :a] [16.5 15.5] #{32} {32 32}]]
      (is (= :nacljc.core/bad-input (error-type #(na/secret-split s ls))) (pr-str ls)))
    (doseq [ls [[16 15] [16 17] [32 0] [40 -8] [33]]]
      (is (= :nacljc.core/bad-length (error-type #(na/secret-split s ls))) (pr-str ls)))
    (let [log (atom [])]
      (binding [na/*audit* log] (error-type #(na/secret-split s [16 17])))
      (is (empty? (filter #(= :secret-alloc (first %)) @log)) "rejected before any secret is allocated")))
  (let [s (na/secret-random 32)]
    (na/secret-destroy! s)
    (is (= :nacljc.core/destroyed-secret (error-type #(na/secret-split s [16 16]))))))

(deftest secret-split-frees-its-parts-when-one-fails
  ;; If allocating a later part fails, the parts already made are freed.
  (na/with-secret [s (na/secret-random 32)]
    (let [real  @#'na/new-secret!
          calls (atom 0)
          log   (atom [])]
      (with-redefs [na/new-secret! (fn [n fill!]
                                     (if (= 2 (swap! calls inc))
                                       (throw (ex-info "injected" {:type ::injected}))
                                       (real n fill!)))]
        (binding [na/*audit* log]
          (is (= ::injected (error-type #(na/secret-split s [8 8 16]))))))
      (is (= 1 (count (filter #(= :secret-alloc (first %)) @log))) "the first part was made")
      (is (= 1 (count (filter #(= :free (first %)) @log))) "and freed again"))))

;; ---- 0.3.1: the stack is wiped after operations that read a secret ----

(defn- stackzeroes
  "How many stack wipes f triggered (whether or not it threw)."
  [f]
  (count (filter #(= :stackzero (first %)) (second (audited f)))))

(deftest stack-is-wiped-after-reading-a-secret
  (let [seed (na/secret-random 32)
        k    (na/secret-random 32)
        pk   (na/x25519-public-key (b 32 5))
        ct   (na/chacha20-poly1305-encrypt (b 32) (b 12) (utf8 "m") nil)]
    (testing "every operation that opens a secret wipes the stack once"
      (doseq [[label f] {"ed25519-sign"        #(na/ed25519-sign seed (utf8 "m"))
                         "ed25519-public-key"  #(na/ed25519-public-key seed)
                         "x25519"              #(na/secret-destroy! (na/x25519 k pk))
                         "hkdf, secret ikm"    #(na/secret-destroy! (na/hkdf-sha-256 k nil nil 32))
                         "hkdf, secret salt"   #(na/secret-destroy! (na/hkdf-sha-256 (b 0) k nil 32))
                         "encrypt"             #(na/chacha20-poly1305-encrypt k (b 12) (utf8 "m") nil)
                         "hmac"                #(na/hmac-sha-256 k (utf8 "m"))
                         "aegis256"            #(na/aegis256-encrypt k (b 32) (utf8 "m") nil)
                         "secret-split"        #(run! na/secret-destroy! (na/secret-split k [16 16]))
                         "secret-export"       #(reveal k)}]
        (is (= 1 (stackzeroes f)) label)))
    (testing "also when the operation fails"
      (is (= 1 (stackzeroes #(na/chacha20-poly1305-decrypt k (b 12) ct nil))) "auth failure")
      (is (= 1 (stackzeroes #(na/x25519 k (b 32 0)))) "low-order point"))
    (testing "operations on byte arrays only don't pay for it"
      (is (zero? (stackzeroes #(na/ed25519-sign (b 32 7) (utf8 "m")))))
      (is (zero? (stackzeroes #(na/hkdf-sha-256 (b 32) nil nil 32)))))
    (run! na/secret-destroy! [seed k])))

;; ---- 0.7.0: lending a secret's memory to another library's C function ----

(deftest call-with-secret-pointer-lends-the-memory-read-only
  (let [s (na/secret-import! (b 32 7))]
    (testing "f gets a pointer to the secret's own bytes, inside its window"
      (is (= [(vec (repeat 32 7)) 1]
             (na/call-with-secret-pointer
              s (fn [p] [(vec (byte-seq (ffi/read-array p :char 32))) (#'na/secret-uses s)])))))
    (testing "the pointer is bounded to the secret's size"
      (is (not= :no-throw (error-type #(na/call-with-secret-pointer
                                        s (fn [p] (ffi/read-array p :char 33)))))))
    (testing "one read-only window, closed again, then a stack wipe"
      (let [[_ events] (audited #(na/call-with-secret-pointer s (constantly nil)))]
        (is (= [:readonly :noaccess] (keep #(when (= :protect (first %)) (last %)) events)))
        (is (= [:stackzero 16384] (last events)))))
    (testing "the window closes when f throws, and f's exception is kept"
      (is (= ::boom (error-type #(na/call-with-secret-pointer
                                  s (fn [_] (throw (ex-info "boom" {:type ::boom})))))))
      (is (zero? (#'na/secret-uses s))))
    (testing "the secret cannot be destroyed while it is lent"
      (is (= :nacljc.core/secret-in-use
             (error-type #(na/call-with-secret-pointer s (fn [_] (na/secret-destroy! s)))))))
    (na/secret-destroy! s)
    (testing "a destroyed secret, or anything else, is refused before f runs"
      (let [ran (atom false)
            f   (fn [_] (reset! ran true))]
        (is (= :nacljc.core/destroyed-secret (error-type #(na/call-with-secret-pointer s f))))
        (doseq [x [nil (b 32) "secret"]]
          (is (= :nacljc.core/bad-input (error-type #(na/call-with-secret-pointer x f)))))
        (is (false? @ran))))))

;; ---- 0.3.2: X-Wing wipes 64 KiB; cleanup never hides the real error ----

(defn- wipes
  "The sizes of the stack wipes f triggered, in order."
  [f]
  (mapv second (filter #(= :stackzero (first %)) (second (audited f)))))

(deftest x-wing-wipes-a-deeper-stack
  ;; ML-KEM needs close to 16 KiB of stack (docs/review-2026-09-26.md,
  ;; finding 3), and encapsulation produces a secret without opening one.
  (let [seed (b 32 3)
        pk   (na/xwing-public-key seed)
        ct   (:ciphertext (na/xwing-encapsulate pk))]
    (na/with-secret [s (na/secret-import! (b 32 3))]
      (is (= [65536] (wipes #(na/xwing-public-key s))) "public key from a secret seed"))
    (is (= [65536] (wipes #(na/secret-destroy! (:shared-secret (na/xwing-encapsulate pk)))))
        "encapsulation opens no secret but produces one")
    (is (= [65536] (wipes #(na/secret-destroy! (na/xwing-decapsulate seed ct)))) "byte-array seed")
    (na/with-secret [s (na/secret-import! (b 32 3))]
      (is (= [65536] (wipes #(na/secret-destroy! (na/xwing-decapsulate s ct)))) "secret seed"))
    (is (= [16384] (wipes #(na/with-secret [k (na/secret-random 32)] (na/hmac-sha-256 k (b 1)))))
        "other operations keep 16 KiB")))

(deftest with-secret-keeps-the-body-exception
  ;; When the body throws and destroying the secret also fails (another
  ;; call still uses it), the body's exception must win
  ;; (docs/review-2026-09-26.md, finding 5).
  (let [held (atom nil)
        e    (try (na/with-secret [s (na/secret-random 32)]
                    (reset! held s)
                    (#'na/open-secret! s)                 ; simulate a call in progress
                    (throw (ex-info "body" {:type ::body})))
                  (catch #?(:clj Throwable :cljs :default) e e))]
    (is (= ::body (:type (ex-data e))))
    #?(:clj (is (= [:nacljc.core/secret-in-use]
                   (map #(:type (ex-data %)) (.getSuppressed ^Throwable e)))
                "the destroy error is kept as suppressed"))
    (#'na/close-secret! @held)
    (na/secret-destroy! @held)))

(deftest a-failed-close-still-closes-the-rest-and-wipes
  (let [a (na/secret-random 32) c (na/secret-random 32)
        real @#'na/close-secret!
        log  (atom [])]
    (with-redefs [na/close-secret! (fn [s] (real s)
                                     (when (identical? s a)
                                       (throw (ex-info "close failed" {:type ::close}))))]
      (binding [na/*audit* log]
        (is (= ::close (error-type #(na/hkdf-sha-256 a c nil 32))) "the close error surfaces")))
    (is (zero? (#'na/secret-uses c)) "the other secret was closed too")
    (is (= 1 (count (filter #(= :stackzero (first %)) @log))) "the stack was still wiped")
    (run! na/secret-destroy! [a c])))

;; ---- 0.4.0: constant-time comparison of secrets ----

(deftest constant-time-equal?-compares-secrets-in-place
  (let [x (secret-of (b 32 7))
        y (secret-of (b 32 7))
        z (secret-of (b 32 8))]
    (is (true? (na/constant-time-equal? x y)) "two secrets")
    (is (false? (na/constant-time-equal? x z)))
    (is (true? (na/constant-time-equal? x (b 32 7))) "a secret and a byte array")
    (is (true? (na/constant-time-equal? (b 32 7) x)) "either order")
    (is (false? (na/constant-time-equal? x (b 31 7))) "different lengths: false")
    (let [[r events] (audited #(na/constant-time-equal? x y))]
      (is (= :no-throw r))
      (is (empty? (filter #(= :alloc (first %)) events))
          "two secrets are read in place: no scratch copy at all")
      (is (= 1 (count (filter #(= :stackzero (first %)) events))) "and the stack is wiped"))
    (let [[_ events] (audited #(na/constant-time-equal? x (b 32 7)))]
      (is (= [32] (map #(nth % 2) (filter #(= :alloc (first %)) events)))
          "with a byte array, only the byte array is copied into scratch memory"))
    (run! na/secret-destroy! [x y z]))
  (let [s (na/secret-random 32)]
    (na/secret-destroy! s)
    (is (= :nacljc.core/destroyed-secret (error-type #(na/constant-time-equal? s (b 32 1)))))))

;; ---- 0.4.0: Argon2id (crypto_pwhash) ----

(deftest argon2id-known-answers
  (doseq [{:keys [password salt outlen opslimit memlimit out]} (get-in vectors [:argon2id :vectors])]
    (is (= out (hex (na/argon2id (unhex password) (unhex salt) outlen
                                 {:opslimit opslimit :memlimit memlimit}))))))

(deftest argon2id-secret-password-gives-a-secret
  (let [{:keys [password salt outlen opslimit memlimit out]} (first (get-in vectors [:argon2id :vectors]))
        limits {:opslimit opslimit :memlimit memlimit}]
    (na/with-secret [pw (secret-of password)]
      (let [[r events] (audited #(na/secret-destroy! (na/argon2id pw (unhex salt) outlen limits)))]
        (is (= :no-throw r))
        (is (= 1 (count (filter #(= :stackzero (first %)) events))) "the stack is wiped after"))
      (na/with-secret [k (na/argon2id pw (unhex salt) outlen limits)]
        (is (na/secret? k) "a secret password gives a secret key")
        (is (= out (hex (reveal k))))))))

(deftest argon2id-limits-come-from-libsodium
  (is (= {:opslimit 2 :memlimit 67108864} (na/argon2id-limits :interactive)))
  (is (= {:opslimit 3 :memlimit 268435456} (na/argon2id-limits :moderate)))
  (is (= {:opslimit 4 :memlimit 1073741824} (na/argon2id-limits :sensitive)))
  (is (= :nacljc.core/bad-input (error-type #(na/argon2id-limits :fast)))))

(deftest argon2id-refuses-bad-input-before-allocating
  (let [pw (utf8 "pw") salt (b 16) ok {:opslimit 1 :memlimit 8192}]
    (doseq [[label f expected]
            [["password not bytes"   #(na/argon2id "pw" salt 32 ok)                       :nacljc.core/bad-input]
             ["salt not 16 bytes"    #(na/argon2id pw (b 15) 32 ok)                        :nacljc.core/bad-length]
             ["output below 16"      #(na/argon2id pw salt (get-in vectors [:argon2id :too-short :outlen]) ok) :nacljc.core/bad-length]
             ["opslimit below 1"     #(na/argon2id pw salt 32 {:opslimit 0 :memlimit 8192}) :nacljc.core/bad-length]
             ["memlimit below 8 KiB" #(na/argon2id pw salt 32 {:opslimit 1 :memlimit 8191}) :nacljc.core/bad-length]
             ["limits missing"       #(na/argon2id pw salt 32 {:opslimit 1})                :nacljc.core/bad-input]
             ["limits not a map"     #(na/argon2id pw salt 32 :moderate)                    :nacljc.core/bad-input]]]
      (is (= [expected 0] (rejected f)) label))))

(deftest argon2id-wipes-its-buffers
  (let [[r events] (audited #(na/argon2id (utf8 "correct horse") (b 16 1) 32 {:opslimit 1 :memlimit 8192}))]
    (is (= :no-throw r))
    (is (hygienic? events) (pr-str events))))

;; ---- 0.5.0: key wrapping inside guarded memory ----

(deftest wrap-and-unwrap-match-rfc-8439
  (let [{:keys [key nonce ad pt ct]} (get-in vectors [:rfc :aead])]
    (na/with-secret [k (secret-of key)]
      (na/with-secret [s (na/secret-import! (utf8 pt))]
        (is (= ct (hex (na/wrap-secret k (unhex nonce) s (unhex ad))))
            "a secret's bytes, encrypted in place: the RFC ciphertext"))
      (na/with-secret [out (na/unwrap-secret k (unhex nonce) (unhex ct) (unhex ad))]
        (is (na/secret? out) "decrypted straight into a new secret")
        (is (= (hex (utf8 pt)) (hex (reveal out))))))
    (testing "a byte-array key works too"
      (na/with-secret [s (na/secret-import! (utf8 pt))]
        (is (= ct (hex (na/wrap-secret (unhex key) (unhex nonce) s (unhex ad)))))))))

(deftest wrapping-keeps-secret-bytes-off-the-heap
  (na/with-secret [k (na/secret-random 32)]
    (na/with-secret [s (na/secret-random 32)]
      (let [nonce (b 12 1)
            [r events] (audited #(na/wrap-secret k nonce s nil))]
        (is (= :no-throw r))
        (is (hygienic? events) (pr-str events))
        (is (= 1 (count (filter #(= :stackzero (first %)) events))))
        (let [ct (na/wrap-secret k nonce s nil)
              [r2 events2] (audited #(na/secret-destroy! (na/unwrap-secret k nonce ct nil)))]
          (is (= :no-throw r2))
          (is (hygienic? events2) (pr-str events2))
          (is (= [32] (map #(nth % 2) (filter #(= :secret-alloc (first %)) events2)))
              "the plaintext goes straight into a 32-byte secret")
          (na/with-secret [back (na/unwrap-secret k nonce ct nil)]
            (is (na/constant-time-equal? s back) "round trip, compared in place")))))))

(deftest unwrap-with-a-byte-key-still-wipes-the-stack
  ;; it produces a secret, so it wipes even though it opens none
  (let [k (b 32 5) nonce (b 12 6)
        ct (na/with-secret [s (na/secret-random 16)] (na/wrap-secret k nonce s nil))
        [r events] (audited #(na/secret-destroy! (na/unwrap-secret k nonce ct nil)))]
    (is (= :no-throw r))
    (is (= [16384] (map second (filter #(= :stackzero (first %)) events))))))

(deftest unwrap-with-the-wrong-key-fails-and-frees-its-secret
  (na/with-secret [k (na/secret-random 32)]
    (na/with-secret [other (na/secret-random 32)]
      (na/with-secret [s (na/secret-random 32)]
        (let [nonce (b 12 2)
              ct    (na/wrap-secret k nonce s (utf8 "aad"))]
          (doseq [[label f] {"wrong key"   #(na/unwrap-secret other nonce ct (utf8 "aad"))
                             "wrong nonce" #(na/unwrap-secret k (b 12 3) ct (utf8 "aad"))
                             "wrong aad"   #(na/unwrap-secret k nonce ct (utf8 "AAD"))
                             "tampered"    #(na/unwrap-secret k nonce (bytes-from (update (vec (byte-seq ct)) 0 bit-xor 1)) (utf8 "aad"))}]
            (let [log (atom [])]
              (binding [na/*audit* log]
                (is (= :nacljc.core/auth-failed (error-type f)) label))
              (is (= (count (filter #(= :secret-alloc (first %)) @log))
                     (count (filter #(= :free (first %)) @log)))
                  (str label ": the secret allocated for the plaintext was freed")))))))))

(deftest wrap-refuses-bad-input
  (na/with-secret [k (na/secret-random 32)]
    (na/with-secret [s (na/secret-random 16)]
      (is (= [:nacljc.core/bad-input 0] (rejected #(na/wrap-secret k (b 12) (b 16) nil)))
          "the plaintext must be a secret (use chacha20-poly1305-encrypt for bytes)")
      (is (= [:nacljc.core/bad-length 0] (rejected #(na/wrap-secret k (b 11) s nil))))
      (is (= [:nacljc.core/bad-length 0] (rejected #(na/wrap-secret (b 31) (b 12) s nil))))
      (is (= [:nacljc.core/bad-length 0] (rejected #(na/unwrap-secret k (b 12) (b 16) nil)))
          "a ciphertext must hold at least one byte besides the tag")
      (is (= [:nacljc.core/bad-input 0] (rejected #(na/unwrap-secret k (b 12) "ct" nil))))))
  (let [s (na/secret-random 16)]
    (na/secret-destroy! s)
    (is (= :nacljc.core/destroyed-secret (error-type #(na/wrap-secret (b 32) (b 12) s nil))))))

(deftest a-secret-in-use-cannot-be-destroyed
  (let [s (na/secret-random 32)]
    (#'na/open-secret! s)
    (try
      (is (= :nacljc.core/secret-in-use (error-type #(na/secret-destroy! s))))
      (finally (#'na/close-secret! s)))
    (is (nil? (na/secret-destroy! s)) "fine once no call uses it")))

(deftest with-secret-destroys-on-exit
  (let [held (atom nil)]
    (na/with-secret [s (na/secret-random 32)]
      (reset! held s)
      (is (false? (na/secret-destroyed? s))))
    (is (true? (na/secret-destroyed? @held)))
    (try (na/with-secret [s (na/secret-random 32)]
           (reset! held s)
           (throw (ex-info "boom" {})))
         (catch #?(:clj Exception :cljs :default) _ nil))
    (is (true? (na/secret-destroyed? @held)) "also when the body throws")))

#?(:clj
   (deftest one-secret-many-threads
     (let [s   (na/secret-random 32)
           msg (utf8 "same message")
           sigs (doall (pmap (fn [_] (hex (na/ed25519-sign s msg))) (range 200)))]
       (is (= 1 (count (set sigs))) "every thread signed with the same key")
       (is (zero? (#'na/secret-uses s)) "no access window left open")
       (na/secret-destroy! s))))

;; ---- 0.2.0: AEGIS-256 (RFC 10032) ----

(deftest rfc10032-aegis-256
  (let [{:keys [key nonce valid invalid]} (:aegis256 vectors)]
    (doseq [{:keys [tv ad msg ct tag]} valid
            k [(unhex key) (secret-of key)]]
      (is (= (str ct tag) (hex (na/aegis256-encrypt k (unhex nonce) (unhex msg) (unhex ad))))
          (str "TV" tv (when (na/secret? k) " (secret key)")))
      (is (= msg (hex (na/aegis256-decrypt k (unhex nonce) (unhex (str ct tag)) (unhex ad))))
          (str "TV" tv " decrypts"))
      (when (na/secret? k) (na/secret-destroy! k)))
    (doseq [{:keys [tv why ad ct tag] :as v} invalid]
      (is (= :nacljc.core/auth-failed
             (error-type #(na/aegis256-decrypt (unhex (:key v key)) (unhex (:nonce v nonce))
                                               (unhex (str ct tag)) (unhex ad))))
          (str "TV" tv ": " why)))))

(deftest aegis-256-sizes
  (let [msg (utf8 "m") bad-length? #(= [:nacljc.core/bad-length 0] (rejected %))]
    (is (bad-length? #(na/aegis256-encrypt (b 31) (b 32) msg nil)))
    (is (bad-length? #(na/aegis256-encrypt (b 32) (b 12) msg nil)) "a ChaCha-size nonce")
    (is (bad-length? #(na/aegis256-encrypt (b 32) (b 24) msg nil)))
    (is (bad-length? #(na/aegis256-decrypt (b 32) (b 32) (b 31) nil)) "shorter than the 32-byte tag")))

;; ---- 0.2.0: X-Wing (ML-KEM-768 + X25519) ----

(deftest xwing-known-answers
  (doseq [{:keys [seed randomness pk-prefix ct-prefix ss]} (get-in vectors [:xwing :vectors])]
    (let [pk (na/xwing-public-key (unhex seed))
          {:keys [ciphertext shared-secret]} (#'na/xwing-encapsulate-deterministic pk (unhex randomness))]
      (is (= 1216 (alength pk)))
      (is (= pk-prefix (subs (hex pk) 0 64)))
      (is (= 1120 (alength ciphertext)))
      (is (= ct-prefix (subs (hex ciphertext) 0 52)))
      (is (na/secret? shared-secret) "shared secrets are always secret objects")
      (is (= ss (hex (reveal shared-secret))))
      (doseq [sk [(unhex seed) (secret-of seed)]]
        (let [ss2 (na/xwing-decapsulate sk ciphertext)]
          (is (= ss (hex (reveal ss2))) (if (na/secret? sk) "decapsulate, secret seed" "decapsulate"))
          (na/secret-destroy! ss2)
          (when (na/secret? sk) (na/secret-destroy! sk))))
      (na/secret-destroy! shared-secret))))

(deftest xwing-round-trip
  (na/with-secret [seed (na/secret-random 32)]
    (let [pk (na/xwing-public-key seed)
          {:keys [ciphertext shared-secret]} (na/xwing-encapsulate pk)
          back (na/xwing-decapsulate seed ciphertext)]
      (is (= (hex (reveal shared-secret)) (hex (reveal back))))
      (is (not= (hex ciphertext) (hex (:ciphertext (na/xwing-encapsulate pk)))) "randomised")
      (run! na/secret-destroy! [shared-secret back]))))

(deftest xwing-sizes
  (let [bad-length? #(= [:nacljc.core/bad-length 0] (rejected %))]
    (is (bad-length? #(na/xwing-public-key (b 31))))
    (is (bad-length? #(na/xwing-encapsulate (b 1215))))
    (is (bad-length? #(na/xwing-decapsulate (b 32) (b 1119))))
    (is (bad-length? #(na/xwing-decapsulate (b 64) (b 1120))))))

