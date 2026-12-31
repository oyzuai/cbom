Imports System.Security.Cryptography
Public Module Digests
    Public Function Sum(input As Byte()) As Byte()
        Return SHA256.HashData(input)
    End Function
End Module
