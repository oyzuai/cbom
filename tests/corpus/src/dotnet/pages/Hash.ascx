<%@ Control Language="C#" %>
<%@ Import Namespace="System.Security.Cryptography" %>
<script runat="server">
    protected void Clicked(object sender, System.EventArgs args) {
        using (var hash = SHA384.Create()) { }
    }
</script>
<asp:Button runat="server" ID="HashButton" OnClick="Clicked" Text="Hash" />
