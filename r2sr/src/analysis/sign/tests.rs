
    use super::*;

    fn graph() -> SignGraph {
        SignGraph {
            cc: 3,
            nbbs: 4,
            edges: 5,
            ebbs: 3,
            bbsum: 64,
        }
    }

    fn item(name: &str, bytes: &[u8], mask: &[u8]) -> SignItem {
        SignItem {
            name: name.to_string(),
            raw_name: name.to_string(),
            demangled: name.to_string(),
            addr: 0x1000,
            size: bytes.len(),
            bytes: bytes.to_vec(),
            mask: mask.to_vec(),
            graph: graph(),
            bbhash: "bb".to_string(),
            refs: vec!["str:hello world".to_string()],
            xrefs: vec![],
            collisions: vec![],
        }
    }

    #[test]
    fn masked_duplicates_score_one() {
        let a = item("f", &[1, 2, 3, 4], &[0xFF, 0x00, 0xFF, 0xFF]);
        let b = item("f", &[1, 9, 3, 4], &[0xFF, 0x00, 0xFF, 0xFF]);
        assert_eq!(bytes_score(&a, &b), 1.0);
        assert_eq!(a.masked_hash(), b.masked_hash());
        assert!(a.masked_equal(&b));
    }

    #[test]
    fn graph_score_exact_is_one() {
        assert_eq!(graph().score(&graph()), 1.0);
        let other = SignGraph {
            cc: 9,
            ..graph()
        };
        assert!(other.score(&graph()) < 1.0);
    }

    #[test]
    fn find_matches_prefers_exact() {
        let db = vec![
            item("alpha", &[1, 2, 3, 4], &[0xFF; 4]),
            item("beta", &[9, 9, 9, 9], &[0xFF; 4]),
        ];
        let index = SignIndex::build(db);
        let target = item("sub_1000", &[1, 2, 3, 4], &[0xFF; 4]);
        let matches = index.find_matches(&target, 0.5, 0);
        assert!(!matches.is_empty());
        assert_eq!(matches[0].name, "alpha");
        assert_eq!(matches[0].score, 1.0);
    }

    #[test]
    fn serialize_roundtrip() {
        let mut original = item("some func (int)", &[0xAA, 0xBB], &[0xFF, 0x0F]);
        original.raw_name = "_Z3fooi".to_string();
        original.demangled = "foo(int)".to_string();
        original.xrefs = vec!["caller, one".to_string()];
        original.collisions = vec!["other".to_string()];
        let text = serialize_signatures(&[original.clone()]);
        let parsed = parse_signatures(&text).expect("parse");
        assert_eq!(parsed.len(), 1);
        let got = &parsed[0];
        assert_eq!(got.name, original.name);
        assert_eq!(got.raw_name, original.raw_name);
        assert_eq!(got.demangled, original.demangled);
        assert_eq!(got.bytes, original.bytes);
        assert_eq!(got.mask, original.mask);
        assert_eq!(got.graph, original.graph);
        assert_eq!(got.refs, original.refs);
        assert_eq!(got.xrefs, original.xrefs);
        assert_eq!(got.collisions, original.collisions);
    }
