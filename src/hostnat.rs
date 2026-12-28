//! The one rule the host needs: addresses of the wall are translated to the address of the host.
//! It is a table that belongs to the netlink socket of this process, so the kernel removes it
//! when the process ends, however it ends.

pub const NFPROTO_INET: u8 = 1;
const NFNL_SUBSYS_NFTABLES: u8 = 10;
const NFT_MSG_NEWTABLE: u16 = 0;
const NFT_MSG_NEWCHAIN: u16 = 3;
const NFT_MSG_NEWRULE: u16 = 6;
const BATCH_BEGIN: u16 = 0x10;
const BATCH_END: u16 = 0x11;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_CREATE: u16 = 0x400;
const NLA_F_NESTED: u16 = 0x8000;
const NFT_TABLE_F_OWNER: u32 = 0x2;
const NF_INET_POST_ROUTING: u32 = 4;
const PRIORITY_SRCNAT: u32 = 100;
const NFT_REG_1: u32 = 1;
const NFT_META_IIFNAME: u32 = 6;
const NFT_CMP_EQ: u32 = 0;
const IFNAMSIZ: usize = 16;

struct Message {
    bytes: Vec<u8>,
}

impl Message {
    fn new(kind: u16, flags: u16, sequence: u32, family: u8, resource: u16) -> Message {
        let mut bytes = Vec::with_capacity(128);
        bytes.extend_from_slice(&[0, 0, 0, 0]);
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(&flags.to_ne_bytes());
        bytes.extend_from_slice(&sequence.to_ne_bytes());
        bytes.extend_from_slice(&0u32.to_ne_bytes());
        bytes.push(family);
        bytes.push(0);
        bytes.extend_from_slice(&resource.to_be_bytes());
        Message { bytes }
    }

    fn attribute(&mut self, kind: u16, data: &[u8]) {
        attribute(&mut self.bytes, kind, data);
    }

    fn finish(mut self) -> Vec<u8> {
        let length = u32::try_from(self.bytes.len()).unwrap_or(0);
        self.bytes[..4].copy_from_slice(&length.to_ne_bytes());
        self.bytes
    }
}

fn attribute(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    let length = u16::try_from(4 + data.len()).unwrap_or(0);
    out.extend_from_slice(&length.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(data);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn nested(kind: u16, inner: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    attribute(&mut out, kind | NLA_F_NESTED, inner);
    out
}

fn text(value: &str) -> Vec<u8> {
    let mut bytes = value.as_bytes().to_vec();
    bytes.push(0);
    bytes
}

fn number(value: u32) -> [u8; 4] {
    value.to_be_bytes()
}

fn expression(name: &str, data: Option<&[u8]>) -> Vec<u8> {
    let mut inner = Vec::new();
    attribute(&mut inner, 1, &text(name));
    if let Some(data) = data {
        inner.extend_from_slice(&nested(2, data));
    }
    nested(1, &inner)
}

/// The batch that makes the table, the chain and the rule, in one transaction.
#[must_use]
pub fn masquerade_batch(table: &str, interface: &str, sequence: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(
        Message::new(
            BATCH_BEGIN,
            NLM_F_REQUEST,
            sequence,
            0,
            u16::from(NFNL_SUBSYS_NFTABLES),
        )
        .finish(),
    );
    let kind = |message: u16| (u16::from(NFNL_SUBSYS_NFTABLES) << 8) | message;
    let flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK;

    let mut table_message =
        Message::new(kind(NFT_MSG_NEWTABLE), flags, sequence + 1, NFPROTO_INET, 0);
    table_message.attribute(1, &text(table));
    table_message.attribute(2, &number(NFT_TABLE_F_OWNER));
    out.extend(table_message.finish());

    let mut chain = Message::new(kind(NFT_MSG_NEWCHAIN), flags, sequence + 2, NFPROTO_INET, 0);
    chain.attribute(1, &text(table));
    chain.attribute(3, &text("post"));
    let mut hook = Vec::new();
    attribute(&mut hook, 1, &number(NF_INET_POST_ROUTING));
    attribute(&mut hook, 2, &number(PRIORITY_SRCNAT));
    chain.bytes.extend_from_slice(&nested(4, &hook));
    chain.attribute(7, &text("nat"));
    out.extend(chain.finish());

    let mut rule = Message::new(kind(NFT_MSG_NEWRULE), flags, sequence + 3, NFPROTO_INET, 0);
    rule.attribute(1, &text(table));
    rule.attribute(2, &text("post"));
    let mut meta = Vec::new();
    attribute(&mut meta, 1, &number(NFT_REG_1));
    attribute(&mut meta, 2, &number(NFT_META_IIFNAME));
    let mut name = [0u8; IFNAMSIZ];
    let bytes = interface.as_bytes();
    let length = bytes.len().min(IFNAMSIZ - 1);
    name[..length].copy_from_slice(&bytes[..length]);
    let mut value = Vec::new();
    attribute(&mut value, 1, &name);
    let mut compare = Vec::new();
    attribute(&mut compare, 1, &number(NFT_REG_1));
    attribute(&mut compare, 2, &number(NFT_CMP_EQ));
    compare.extend_from_slice(&nested(3, &value));
    let mut expressions = Vec::new();
    expressions.extend(expression("meta", Some(&meta)));
    expressions.extend(expression("cmp", Some(&compare)));
    expressions.extend(expression("masq", None));
    rule.bytes.extend_from_slice(&nested(4, &expressions));
    out.extend(rule.finish());

    out.extend(
        Message::new(
            BATCH_END,
            NLM_F_REQUEST,
            sequence + 4,
            0,
            u16::from(NFNL_SUBSYS_NFTABLES),
        )
        .finish(),
    );
    out
}

/// Reads the acknowledgements of a batch: Ok when every message was accepted, else the first errno.
pub fn read_acks(mut bytes: &[u8]) -> Result<u32, i32> {
    let mut acknowledged = 0;
    while bytes.len() >= 16 {
        let length = usize::try_from(u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            .unwrap_or(0);
        let kind = u16::from_ne_bytes([bytes[4], bytes[5]]);
        if length < 16 || length > bytes.len() {
            break;
        }
        if kind == 2 && length >= 20 {
            let error = i32::from_ne_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
            if error != 0 {
                return Err(-error);
            }
            acknowledged += 1;
        }
        let step = (length + 3) & !3;
        bytes = bytes.get(step..).unwrap_or(&[]);
    }
    Ok(acknowledged)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn messages(bytes: &[u8]) -> Vec<(u16, usize)> {
        let mut out = Vec::new();
        let mut at = 0;
        while at < bytes.len() {
            let length =
                usize::try_from(u32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap())).unwrap();
            let kind = u16::from_ne_bytes(bytes[at + 4..at + 6].try_into().unwrap());
            out.push((kind, length));
            assert_eq!(at % 4, 0);
            at += (length + 3) & !3;
        }
        assert_eq!(at, bytes.len());
        out
    }

    #[test]
    fn the_batch_is_five_aligned_messages_in_order() {
        let batch = masquerade_batch("scopewall1", "sw99", 100);
        let list = messages(&batch);
        let kinds: Vec<u16> = list.iter().map(|(kind, _)| *kind).collect();
        assert_eq!(kinds, vec![0x10, 0x0a00, 0x0a03, 0x0a06, 0x11]);
    }

    #[test]
    fn the_table_is_owned_by_the_socket() {
        let batch = masquerade_batch("scopewall1", "sw99", 1);
        let table = &batch[20..];
        let name_at = table
            .windows(11)
            .position(|window| window == b"scopewall1\0")
            .unwrap();
        assert!(name_at > 0);
        let flags_at = table
            .windows(8)
            .position(|window| {
                window[..2] == 8u16.to_ne_bytes() && window[2..4] == 2u16.to_ne_bytes()
            })
            .unwrap();
        assert_eq!(&table[flags_at + 4..flags_at + 8], &2u32.to_be_bytes());
    }

    #[test]
    fn the_interface_name_is_padded_to_the_size_of_the_kernel() {
        let batch = masquerade_batch("t", "sw99", 1);
        let at = batch
            .windows(5)
            .position(|window| window == b"sw99\0")
            .unwrap();
        assert_eq!(&batch[at..at + 16], b"sw99\0\0\0\0\0\0\0\0\0\0\0\0");
    }

    #[test]
    fn an_overlong_interface_name_is_cut_not_overrun() {
        let batch = masquerade_batch("t", "a-very-long-interface-name", 1);
        assert!(batch.windows(15).any(|window| window == b"a-very-long-int"));
    }

    #[test]
    fn acks_are_read_and_the_first_error_wins() {
        let mut ok = Vec::new();
        for _ in 0..3 {
            ok.extend_from_slice(&36u32.to_ne_bytes());
            ok.extend_from_slice(&2u16.to_ne_bytes());
            ok.extend_from_slice(&[0; 10]);
            ok.extend_from_slice(&0i32.to_ne_bytes());
            ok.extend_from_slice(&[0; 16]);
        }
        assert_eq!(read_acks(&ok), Ok(3));
        let mut bad = ok.clone();
        bad[16..20].copy_from_slice(&(-1i32).to_ne_bytes());
        assert_eq!(read_acks(&bad), Err(1));
        assert_eq!(read_acks(&[1, 2, 3]), Ok(0));
        let mut lying = vec![0u8; 20];
        lying[..4].copy_from_slice(&9999u32.to_ne_bytes());
        assert_eq!(read_acks(&lying), Ok(0));
    }
}
