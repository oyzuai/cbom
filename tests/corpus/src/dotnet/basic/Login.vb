' Visual Basic makes the same assemblies.
Imports System.Security.Cryptography

Public Class Login
    Public Function Check(password As Byte(), key As Byte()) As Byte()
        Using mac As New HMACSHA256(key)
            Using aes As New AesManaged()
                aes.Mode = CipherMode.ECB
                Return New TwofishCipher(key).Encrypt(mac.ComputeHash(password))
            End Using
        End Using
    End Function
End Class

' Only its name says what it is.
Public Class TwofishCipher
    Private ReadOnly key As Byte()

    Public Sub New(key As Byte())
        Me.key = key
    End Sub

    Public Function Encrypt(block As Byte()) As Byte()
        Return block
    End Function
End Class
