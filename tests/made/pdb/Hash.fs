module Digests
open System.Security.Cryptography
let sum (input:byte[]) =
    SHA256.HashData(input)
