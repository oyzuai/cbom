Option Strict Off
Public Class Example
    Private Class SHA256
        Public Shared Function Create() As Integer
            Return 1
        End Function
    End Class
    Public Function Number() As Integer
        Return SHA256.Create()
    End Function
End Class
