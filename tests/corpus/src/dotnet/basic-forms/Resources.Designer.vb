' Hand-written fixture with the layout used by the Visual Studio designer.
Option Strict On
Imports System
Imports System.Drawing

Namespace My.Resources
    <Serializable()> _
    Partial Friend Class Resources
#If _MyType = "WindowsForms" Then
        Private ReadOnly titleFont As New Font("Calibri", 9.75!)
#Else
        Private ReadOnly titleFont As New Font("Calibri", 10.0!)
#End If
    End Class
End Namespace
