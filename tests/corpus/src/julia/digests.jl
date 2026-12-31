module Checks
import SHA
using SHA: sha256, sha3_512

first_digest = SHA.sha1("example")
second_digest = sha256("example")
function last_digest(input)
    return sha3_512(input)
end
end
