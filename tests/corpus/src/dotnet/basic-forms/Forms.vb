Imports System
Imports System.Runtime.InteropServices
Imports System.Security.Cryptography

Class Forms(Of T As {Class, New})
    Enum Shade As Byte
        Light = 1
        Dark
    End Enum

    Private rows() As String
    Private storage(4096) As Byte

    Private Shared Sub Run(action As Action)
        action()
    End Sub

#If DEBUG Then
    Sub Read(Of U As T)(<[In], Out> ByRef flag As Boolean)
        SHA256.Create()
#Else
    Sub Read(Of U As T)(<[In], Out> ByRef flag As Boolean)
        SHA384.Create()
#End If
        Dim bytes(MD5.Create().HashSize) As Byte
        ReDim bytes(0 To 2)
        ReDim Preserve bytes(10I)
        Erase bytes, rows
        Run(Sub()
                SHA512.Create()
            End Sub)
        If flag Then MD5.Create() Else SHA1.Create()
    End Sub
End Class
