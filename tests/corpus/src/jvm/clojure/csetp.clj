(ns csetp)
(defn f [s] (.setEnabledProtocols s (into-array String ["TLSv1"])))
