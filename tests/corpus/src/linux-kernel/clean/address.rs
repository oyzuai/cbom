pub struct Address<'a> {
    pub name: &'a str,
}

pub const LOCAL: Address<'_> = Address { name: "local.sock" };
