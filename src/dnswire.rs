use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::IpAddr;

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_ANY: u16 = 255;
const CLASS_IN: u16 = 1;
const CLASS_ANY: u16 = 255;
const TTL: u32 = 30;
const MAX_UDP: usize = 512;
const MAX_NAME: usize = 255;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rcode {
    NoError = 0,
    FormErr = 1,
    NxDomain = 3,
    NotImp = 4,
    Refused = 5,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Query {
    pub id: u16,
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    pub recursion_desired: bool,
    question: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Malformed {
    TooShort,
    NotAQuery,
    Opcode(u16),
    Questions,
    Name,
}

/// Reads one question from a packet. Nothing in a packet is trusted.
pub fn parse(packet: &[u8]) -> Result<Query, (Option<u16>, Malformed)> {
    let id = packet
        .get(..2)
        .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]));
    let fail = |kind| Err((id, kind));
    let Some(header) = packet.get(..12) else {
        return fail(Malformed::TooShort);
    };
    let flags = u16::from_be_bytes([header[2], header[3]]);
    if flags & 0x8000 != 0 {
        return fail(Malformed::NotAQuery);
    }
    let opcode = (flags >> 11) & 0xf;
    if opcode != 0 {
        return fail(Malformed::Opcode(opcode));
    }
    if u16::from_be_bytes([header[4], header[5]]) != 1 {
        return fail(Malformed::Questions);
    }
    let mut at = 12;
    let mut name = String::new();
    loop {
        let Some(&length) = packet.get(at) else {
            return fail(Malformed::Name);
        };
        at += 1;
        if length == 0 {
            break;
        }
        if length & 0xc0 != 0 {
            return fail(Malformed::Name);
        }
        let Some(label) = packet.get(at..at + usize::from(length)) else {
            return fail(Malformed::Name);
        };
        at += usize::from(length);
        if !name.is_empty() {
            name.push('.');
        }
        for &byte in label {
            if byte.is_ascii_graphic() && byte != b'.' && byte != b'\\' {
                name.push(char::from(byte.to_ascii_lowercase()));
            } else {
                let _ = write!(name, "\\{byte:03}");
            }
        }
        if at - 12 > MAX_NAME {
            return fail(Malformed::Name);
        }
    }
    let Some(tail) = packet.get(at..at + 4) else {
        return fail(Malformed::TooShort);
    };
    let qtype = u16::from_be_bytes([tail[0], tail[1]]);
    let qclass = u16::from_be_bytes([tail[2], tail[3]]);
    let question = packet.get(12..at + 4).unwrap_or(&[]).to_vec();
    Ok(Query {
        id: id.unwrap_or(0),
        name,
        qtype,
        qclass,
        recursion_desired: flags & 0x0100 != 0,
        question,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Answered,
    UnknownName,
    Unsupported,
}

/// What the resolver inside the namespace says: only the pinned names, only the pinned addresses.
#[must_use]
pub fn answer(query: &Query, pinned: &BTreeMap<String, Vec<IpAddr>>) -> (Vec<u8>, Outcome) {
    if query.qclass != CLASS_IN && query.qclass != CLASS_ANY {
        return (respond(query, Rcode::Refused, &[]), Outcome::Unsupported);
    }
    let Some(addresses) = pinned.get(&query.name) else {
        return (respond(query, Rcode::NxDomain, &[]), Outcome::UnknownName);
    };
    let wanted: Vec<IpAddr> = addresses
        .iter()
        .copied()
        .filter(|address| {
            matches!(
                (query.qtype, address),
                (TYPE_A, IpAddr::V4(_)) | (TYPE_AAAA, IpAddr::V6(_)) | (TYPE_ANY, _)
            )
        })
        .collect();
    (respond(query, Rcode::NoError, &wanted), Outcome::Answered)
}

#[must_use]
pub fn respond(query: &Query, rcode: Rcode, addresses: &[IpAddr]) -> Vec<u8> {
    build(
        query.id,
        query.recursion_desired,
        &query.question,
        rcode,
        addresses,
    )
}

#[must_use]
pub fn format_error(id: u16, rcode: Rcode) -> Vec<u8> {
    build(id, false, &[], rcode, &[])
}

fn build(
    id: u16,
    recursion_desired: bool,
    question: &[u8],
    rcode: Rcode,
    addresses: &[IpAddr],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(MAX_UDP);
    out.extend_from_slice(&id.to_be_bytes());
    let mut flags: u16 = 0x8000 | 0x0080 | rcode as u16;
    if recursion_desired {
        flags |= 0x0100;
    }
    if rcode == Rcode::NoError {
        flags |= 0x0400;
    }
    out.extend_from_slice(&flags.to_be_bytes());
    let questions: u16 = u16::from(!question.is_empty());
    out.extend_from_slice(&questions.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(question);
    let mut count: u16 = 0;
    for address in addresses {
        let (kind, data): (u16, Vec<u8>) = match address {
            IpAddr::V4(v4) => (TYPE_A, v4.octets().to_vec()),
            IpAddr::V6(v6) => (TYPE_AAAA, v6.octets().to_vec()),
        };
        if out.len() + 12 + data.len() > MAX_UDP || question.is_empty() {
            out[2] |= 0x02;
            break;
        }
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&TTL.to_be_bytes());
        out.extend_from_slice(&u16::try_from(data.len()).unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&data);
        count += 1;
    }
    out[6..8].copy_from_slice(&count.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn question(name: &str, qtype: u16, qclass: u16) -> Vec<u8> {
        let mut packet = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            packet.push(u8::try_from(label.len()).unwrap());
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&qtype.to_be_bytes());
        packet.extend_from_slice(&qclass.to_be_bytes());
        packet
    }

    fn pinned() -> BTreeMap<String, Vec<IpAddr>> {
        let mut map = BTreeMap::new();
        map.insert(
            "shop.acme.example".to_owned(),
            vec!["10.20.0.5".parse().unwrap(), "2001:db8::5".parse().unwrap()],
        );
        map
    }

    #[test]
    fn answers_a_and_aaaa_from_the_pinned_set_only() {
        let query = parse(&question("Shop.Acme.Example", TYPE_A, 1)).unwrap();
        assert_eq!(query.name, "shop.acme.example");
        let (reply, outcome) = answer(&query, &pinned());
        assert_eq!(outcome, Outcome::Answered);
        assert_eq!(&reply[..2], &[0x12, 0x34]);
        assert_eq!(reply[3] & 0xf, 0);
        assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 1);
        assert_eq!(&reply[reply.len() - 4..], &[10, 20, 0, 5]);
        let query = parse(&question("shop.acme.example", TYPE_AAAA, 1)).unwrap();
        let (reply, _) = answer(&query, &pinned());
        assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 1);
        assert_eq!(reply[reply.len() - 1], 5);
    }

    #[test]
    fn other_types_of_a_known_name_have_no_data() {
        let query = parse(&question("shop.acme.example", 15, 1)).unwrap();
        let (reply, outcome) = answer(&query, &pinned());
        assert_eq!(outcome, Outcome::Answered);
        assert_eq!(reply[3] & 0xf, 0);
        assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 0);
    }

    #[test]
    fn unknown_names_do_not_exist() {
        let query = parse(&question("evil.example", TYPE_A, 1)).unwrap();
        let (reply, outcome) = answer(&query, &pinned());
        assert_eq!(outcome, Outcome::UnknownName);
        assert_eq!(reply[3] & 0xf, 3);
        assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 0);
    }

    #[test]
    fn a_name_that_is_a_prefix_or_suffix_does_not_match() {
        for name in [
            "acme.example",
            "x.shop.acme.example",
            "shop.acme.example.evil.example",
            "shop-acme.example",
        ] {
            let query = parse(&question(name, TYPE_A, 1)).unwrap();
            assert_eq!(answer(&query, &pinned()).1, Outcome::UnknownName, "{name}");
        }
    }

    #[test]
    fn other_classes_are_refused() {
        let query = parse(&question("shop.acme.example", TYPE_A, 3)).unwrap();
        let (reply, outcome) = answer(&query, &pinned());
        assert_eq!(outcome, Outcome::Unsupported);
        assert_eq!(reply[3] & 0xf, 5);
    }

    #[test]
    fn malformed_packets_are_refused_by_the_parser() {
        let good = question("a.example", TYPE_A, 1);
        assert_eq!(parse(&good[..5]).unwrap_err().1, Malformed::TooShort);
        assert_eq!(
            parse(&good[..good.len() - 1]).unwrap_err().1,
            Malformed::TooShort
        );
        let mut response = good.clone();
        response[2] |= 0x80;
        assert_eq!(parse(&response).unwrap_err().1, Malformed::NotAQuery);
        let mut opcode = good.clone();
        opcode[2] |= 0x28;
        assert_eq!(parse(&opcode).unwrap_err().1, Malformed::Opcode(5));
        let mut two = good.clone();
        two[5] = 2;
        assert_eq!(parse(&two).unwrap_err().1, Malformed::Questions);
        let mut pointer = good.clone();
        pointer[12] = 0xc0;
        assert_eq!(parse(&pointer).unwrap_err().1, Malformed::Name);
        let mut long = vec![0; 12];
        long[5] = 1;
        for _ in 0..10 {
            long.push(63);
            long.extend_from_slice(&[b'a'; 63]);
        }
        long.extend_from_slice(&[0, 0, 1, 0, 1]);
        assert_eq!(parse(&long).unwrap_err().1, Malformed::Name);
        let mut label_past_end = vec![0; 12];
        label_past_end[5] = 1;
        label_past_end.extend_from_slice(&[20, b'a']);
        assert_eq!(parse(&label_past_end).unwrap_err().1, Malformed::Name);
    }

    #[test]
    fn odd_bytes_in_a_name_are_written_out_and_never_match() {
        let mut packet = vec![0; 12];
        packet[5] = 1;
        packet.extend_from_slice(&[4, 0x1b, b'[', b'2', b'J', 0, 0, 1, 0, 1]);
        let query = parse(&packet).unwrap();
        assert_eq!(query.name, "\\027[2j");
        assert_eq!(answer(&query, &pinned()).1, Outcome::UnknownName);
        let mut dotted = vec![0; 12];
        dotted[5] = 1;
        dotted.extend_from_slice(&[3, b'a', b'.', b'b', 0, 0, 1, 0, 1]);
        assert_eq!(parse(&dotted).unwrap().name, "a\\046b");
    }

    #[test]
    fn a_format_error_has_only_the_id() {
        let reply = format_error(0xabcd, Rcode::FormErr);
        assert_eq!(reply.len(), 12);
        assert_eq!(&reply[..2], &[0xab, 0xcd]);
        assert_eq!(reply[3] & 0xf, 1);
    }

    #[test]
    fn a_long_answer_is_cut_and_marked() {
        let many: Vec<IpAddr> = (0..60).map(|i| IpAddr::from([10, 0, 0, i])).collect();
        let mut map = BTreeMap::new();
        map.insert("big.example".to_owned(), many);
        let query = parse(&question("big.example", TYPE_A, 1)).unwrap();
        let (reply, _) = answer(&query, &map);
        assert!(reply.len() <= 512);
        assert_eq!(reply[2] & 0x02, 0x02);
    }

    mod property {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn no_input_makes_the_parser_fail_badly(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
                if let Ok(query) = parse(&bytes) {
                    let (reply, _) = answer(&query, &pinned());
                    prop_assert!(reply.len() <= 512);
                    prop_assert!(reply.len() >= 12);
                }
            }
        }
    }
}
