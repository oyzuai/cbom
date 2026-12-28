(ns samples.clojure-call
  (:import [java.security MessageDigest]))

(defn digest [provider]
  (MessageDigest/getInstance "SHA-512" provider))
