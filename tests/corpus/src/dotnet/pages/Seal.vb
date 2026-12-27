Imports Hash = System.Security.Cryptography.SHA256
Imports <xmlns:p="urn:example">

Public Module Seal
    Public Function Digest(data As Byte()) As Byte()
        Rem MD5.Create()
        Dim [Class] = "a ""quote""" & "b"
        Using Hasher = hAsH. _
            cReAtE
            Return hasher.ComputeHash(
                data)
        End Using
    End Function

    Public Sub Cipher()
        With New AesManaged()
            .Mode = CipherMode.CBC
            .KeySize = &H80
        End With
    End Sub
End Module
