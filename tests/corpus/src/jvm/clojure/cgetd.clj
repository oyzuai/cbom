(ns cgetd)
(defn f [a] (javax.crypto.Cipher/getInstance a))
(defn g [] (f "DES"))
