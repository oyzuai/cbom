Public Module Kernel
    Private Declare Function socket Lib "libc" (family As Integer, kind As Integer, protocol As Integer) As Integer

    Public Function Open() As Integer
        Return socket(38, 5, 0)
    End Function
End Module
