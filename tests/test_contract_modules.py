import unittest

from agents_wire.envelope import ack_permitted, make_ack, make_resync, validate_ack, validate_batch, validate_resync
from agents_wire.errors import ActorError, EnvelopeError
from agents_wire.hlc import (
    Hlc,
    format_hlc,
    fresh_ord_from_max,
    is_hlc,
    normalize_node_id,
    parse_hlc,
)
from agents_wire.manifest import load_seed_manifest
from agents_wire.ops import (
    encode_attr_hmac_scrub,
    encode_attr_scrub,
    keyed_value_fingerprint,
    parse_scrub_note,
    value_fingerprint,
)
from agents_wire.origin import (
    LOCAL_ACTOR_KINDS,
    RECOGNIZED_ACTOR_KINDS,
    is_local_origin,
    local_origin_prefixes,
    parse_actor,
    should_suppress_echo,
)


class HlcTests(unittest.TestCase):
    def test_shape_parse_and_normalization(self):
        self.assertTrue(is_hlc("0000000017000.00042.node_1"))
        self.assertEqual(parse_hlc("0000000017000.00042.node_1"), (17000, 42, "node_1"))
        self.assertEqual(normalize_node_id("did:key:z abc"), "k_91f07593789bd68a")
        self.assertEqual(format_hlc(17000, 42, "node"), "0000000017000.00042.node")

    def test_tick_order_and_observe_clamp(self):
        clock = Hlc("node")
        one = clock.tick()
        two = clock.tick()
        self.assertLess(one, two)
        clock.observe("9999999999999.99999.other")
        three = clock.tick()
        self.assertTrue(is_hlc(three))
        self.assertLess(int(three.split(".", 1)[0]), 9999999999999)

    def test_fresh_ord_only_valid_hlc_seed(self):
        # Klanker semantics: malformed/legacy max ord never inflates the seed.
        self.assertEqual(
            fresh_ord_from_max("9999999999999.00000.bad node!", "node", now_ms=17000),
            "0000000017000.00000.node",
        )
        self.assertEqual(
            fresh_ord_from_max("0000000017000.00000.node", "node", now_ms=17000),
            "0000000017001.00000.node",
        )


class OriginAndOpsTests(unittest.TestCase):
    def test_actor_grammar(self):
        actor = parse_actor("proj@node1:session:abc")
        self.assertTrue(actor.classified)
        self.assertTrue(actor.local_class)
        bare = parse_actor("node1")
        self.assertFalse(bare.classified)
        with self.assertRaises(ActorError):
            parse_actor("bad actor")

    def test_echo_suppression(self):
        prefixes = local_origin_prefixes("node1")
        self.assertIn("proj@node1:", prefixes)
        self.assertTrue(is_local_origin(None, "node1"))
        self.assertTrue(is_local_origin("node1", "node1"))
        self.assertTrue(is_local_origin("proj@node1:x", "node1"))
        self.assertFalse(is_local_origin("proj@node2:x", "node1"))
        self.assertTrue(should_suppress_echo("proj@peer:x", peer="peer", exclude_origin_prefixes=("proj@peer:",)))

    def test_scrub_note_vocabulary(self):
        note = encode_attr_scrub("test:title", "secret")
        self.assertEqual(note, "attr-hash:test:title:2bb80d537b1d")
        parsed = parse_scrub_note(note)
        self.assertEqual(parsed.kind, "attr_hash")
        self.assertEqual(parsed.target, "test:title")
        self.assertEqual(value_fingerprint("secret"), "2bb80d537b1d")
        self.assertEqual(parse_scrub_note("entity:1").kind, "entity")

    def test_relay_is_a_sanctioned_local_actor_kind(self):
        # klanker#327: relay@ storeproj lifecycle tombstones are local
        # projections of their owning node and drain the local-origin lane.
        self.assertIn("relay", LOCAL_ACTOR_KINDS)
        self.assertEqual(RECOGNIZED_ACTOR_KINDS, LOCAL_ACTOR_KINDS)
        self.assertIn("relay@node1:", local_origin_prefixes("node1"))
        self.assertTrue(is_local_origin("relay@node1:ses_1", "node1"))
        self.assertFalse(is_local_origin("relay@node2:ses_1", "node1"))

    def test_keyed_attr_hmac_scrub_vocabulary(self):
        key = bytes.fromhex("0011223344556677889900112233445566778899001122334455667788990011")
        note = encode_attr_hmac_scrub("cfg:key", "secret-value", key)
        self.assertTrue(note.startswith("attr-hmac:v1:cfg:key:"))
        parsed = parse_scrub_note(note)
        self.assertEqual(parsed.kind, "attr_hmac")
        self.assertEqual(parsed.target, "cfg:key")
        self.assertEqual(parsed.key_gen, 1)
        self.assertEqual(len(parsed.value), 32)
        # Keyed fingerprints are generation-independent in shape but the note
        # carries the generation so receivers pick the right key version.
        gen2 = parse_scrub_note(encode_attr_hmac_scrub("cfg:key", "secret-value", key, gen=2))
        self.assertEqual(gen2.key_gen, 2)
        self.assertEqual(gen2.value, parsed.value)
        # Cross-attr domain separation: identical value, different attr.
        self.assertNotEqual(
            keyed_value_fingerprint("cfg:key", "x", key),
            keyed_value_fingerprint("cfg:other", "x", key),
        )
        # Key separation: identical attr+value, different key.
        self.assertNotEqual(
            keyed_value_fingerprint("cfg:key", "x", key),
            keyed_value_fingerprint("cfg:key", "x", b"z" * 16),
        )
        for bad_note in ("attr-hmac:v0:cfg:key:" + "a" * 32,
                         "attr-hmac:v-1:cfg:key:" + "a" * 32,
                         "attr-hmac:vx:cfg:key:" + "a" * 32,
                         "attr-hmac:v1:cfg:key:" + "a" * 31,
                         "attr-hmac:v1:cfg:key:" + "A" * 32,
                         "attr-hmac:v1::" + "a" * 32,
                         "attr-hmac:v1:cfg:key"):
            with self.subTest(note=bad_note):
                with self.assertRaises(EnvelopeError):
                    parse_scrub_note(bad_note)
        with self.assertRaises(EnvelopeError):
            encode_attr_hmac_scrub("cfg:key", "x", key, gen=0)
        with self.assertRaises(EnvelopeError):
            encode_attr_hmac_scrub("cfg:key", "x", key, gen=True)
        with self.assertRaises(EnvelopeError):
            keyed_value_fingerprint("cfg:key", "x", b"short")
        with self.assertRaises(EnvelopeError):
            keyed_value_fingerprint("", "x", key)
        # Existing vocabulary is unchanged.
        self.assertEqual(parse_scrub_note("attr:test:title").kind, "attr_spec")
        self.assertEqual(parse_scrub_note("attr-hash:test:title:2bb80d537b1d").kind, "attr_hash")
        self.assertEqual(parse_scrub_note("entity:1").kind, "entity")
        self.assertIsNone(parse_scrub_note("entity:1").key_gen)


class FrameTests(unittest.TestCase):
    def test_batch_ack_resync_validation(self):
        env = {
            "v": 1, "actor": "nodeA", "seq": 1,
            "hlc": "0000000017000.00000.nodeA", "op": "assert", "note": None,
            "datoms": [{"e": "e", "a": "a", "v": "v", "added": True}],
        }
        batch = validate_batch({"v": 1, "ws": "ws1", "batch_cursor": 7, "envelopes": [env]})
        self.assertEqual(batch["batch_cursor"], 7)
        self.assertEqual(validate_ack({"ws": "ws1", "cursor": 7})["cursor"], 7)
        self.assertEqual(validate_resync({"user": "u1"}), {"user": "u1"})
        self.assertEqual(make_ack("workspace", "ws1", 7, stats={"refused": 0, "errors": 0}), {"ws": "ws1", "cursor": 7})
        self.assertFalse(ack_permitted({"refused": 1}))
        with self.assertRaisesRegex(EnvelopeError, "ack withheld"):
            make_ack("workspace", "ws1", 7, stats={"refused": 1})
        self.assertEqual(make_resync("user", "u1"), {"user": "u1"})
        with self.assertRaises(EnvelopeError):
            validate_batch({"v": 1, "ws": "ws1", "user": "u", "batch_cursor": 7, "envelopes": []})
        with self.assertRaises(EnvelopeError):
            validate_ack({"ws": "ws1", "cursor": -1})


class ManifestTests(unittest.TestCase):
    def test_seed_manifest_valid_and_nonempty(self):
        doc = load_seed_manifest()
        self.assertEqual(doc["manifest"], "agents-oplog-attrs")
        self.assertEqual(len(doc["attrs"]), 195)
        names = {row["name"] for row in doc["attrs"]}
        self.assertIn("msg:session", names)
        self.assertIn("state:value", names)
        self.assertIn("title", names)
        self.assertIn("artifact:row", names)
        self.assertIn("sched_run:status", names)
        self.assertIn("signer_rev:did", names)
        self.assertIn("mission:meta", names)
        self.assertIn("mission:link", names)
        self.assertIn("user_device:device_id", names)
        self.assertIn("user_ws:grant_sig", names)
        self.assertIn("ws_member:uid", names)
        self.assertIn("user_specialist:role_prompt", names)
        self.assertIn("chat_session:uid", names)
        self.assertIn("chat_msg:content", names)


if __name__ == "__main__":
    unittest.main()
