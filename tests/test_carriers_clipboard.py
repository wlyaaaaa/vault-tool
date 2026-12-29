import contextlib
import ctypes
import io
import tarfile
import unittest
from unittest import mock

import test_vault_tool
from test_recovery_regressions import archive, KDF
import vault_tool as v


class CarrierTests(test_vault_tool._FlowBase):
    cover = b"\xff\xd8cover fixture\xff\xd9"

    def save(self, blob):
        source = v.pack_stego_image(self.cover, blob)
        v.VAULT_FILE.write_bytes(source)
        return source

    def read(self, path=None):
        cover, blob = v.split_stego_image((path or v.VAULT_FILE).read_bytes())
        self.assertEqual(self.cover, cover)
        self.assertTrue(blob.startswith(v.MAGIC_V3))
        return blob

    def dual(self):
        return v._pack_vault_v3("inner", archive({"in.txt": b"first"}), kdf=KDF,
                                decoy_password="outer", decoy_plaintext=archive({"out.txt": b"second"}))

    def test_add_preserves_cover_and_unopened_slot(self):
        old = self.dual()
        self.save(old)
        self.make_source(**{"new.txt": "NEW"})
        self.run_with(v.add_files_mode, ["inner"], ["", ""])
        new = self.read()
        end = v.vault_slot_layout(old)[0]
        self.assertEqual(new[:end], old[:end])
        data, layer = v._decrypt_blob("inner", new)
        self.assertEqual(layer, 1)
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            self.assertEqual(tar.extractfile("new.txt").read(), b"NEW")
            self.assertEqual(tar.extractfile("in.txt").read(), b"first")

    def test_rebuild_both_slots_in_new_carrier(self):
        original = self.save(self.dual())
        out = self.tmp / "copy.jpg"
        self.run_with(lambda: v.rebuild_mode(out), ["inner", "outer", "i", "i", "o", "o"], ["n"])
        self.assertEqual(v.VAULT_FILE.read_bytes(), original)
        rebuilt = self.read(out)
        for password, layer, name in (("i", 1, "in.txt"), ("o", 0, "out.txt")):
            data, actual = v._decrypt_blob(password, rebuilt)
            self.assertEqual(actual, layer)
            with tarfile.open(fileobj=io.BytesIO(data)) as tar:
                self.assertEqual(tar.getnames(), [name])

    def test_decoy_preserves_cover_and_full_backup(self):
        payload = archive({"real.txt": b"fixture"})
        original = self.save(v._pack_vault_v3("real", payload, kdf=KDF))
        v.DECOY_SOURCE_DIR.mkdir()
        (v.DECOY_SOURCE_DIR / "decoy.txt").write_bytes(b"test")
        self.run_with(v.setup_decoy_mode, ["real", "other", "other"], [])
        blob = self.read()
        self.assertEqual(v._decrypt_blob("real", blob), (payload, 1))
        self.assertEqual(v._decrypt_blob("other", blob)[1], 0)
        self.assertEqual((self.tmp / "vault.enc.bak").read_bytes(), original)

    def test_add_rejects_old_format_before_prompts_then_migration_keeps_image(self):
        original = self.save(v._pack_vault("old", b"fixture"))
        self.run_with(v.add_files_mode, [], [])
        self.assertFalse(v.SOURCE_DIR.exists())
        self.assertEqual(v.VAULT_FILE.read_bytes(), original)
        self.run_with(v.migrate_mode, ["old"], ["n"])
        self.assertEqual(v._decrypt_blob("old", self.read()), (b"fixture", 0))
        self.assertEqual((self.tmp / "vault.enc.bak").read_bytes(), original)

    def test_hidden_expansion_requires_other_password_even_with_confirmation(self):
        blob = self.dual()
        with self.assertRaisesRegex(v.VaultOperationError, "other_password_required"):
            v.expand_unlocked_slot(blob, "inner", None, 1, archive({"new": b"test"}), allow_single_layer=True)

    def test_find_legacy_backup(self):
        backup = self.tmp / "vault.enc.v1bak"
        backup.touch()
        with mock.patch.object(v, "BASE", self.tmp):
            self.assertEqual(v._find_backups(), [backup])


class ClipboardTests(unittest.TestCase):
    def setUp(self):
        self.u, self.k = u, k = mock.Mock(), mock.Mock()
        self.blocks, self.formats = {}, {}

        def allocate(flags, size):
            buf = ctypes.create_string_buffer(size)
            handle = ctypes.addressof(buf)
            self.blocks[handle] = buf
            return handle

        def publish(fmt, handle):
            self.formats[fmt] = handle
            return handle

        k.GlobalAlloc.side_effect = allocate
        k.GlobalLock.side_effect = lambda h: h
        k.GlobalSize.side_effect = lambda h: len(self.blocks[h])
        u.RegisterClipboardFormatW.side_effect = {
            "ExcludeClipboardContentFromMonitorProcessing": 100,
            "CanIncludeInClipboardHistory": 101,
        }.get
        u.SetClipboardData.side_effect = publish
        u.GetClipboardData.side_effect = self.formats.get
        u.EmptyClipboard.side_effect = lambda: self.formats.clear() or True
        for patch in (mock.patch.object(v, "_IS_WINDOWS", True),
                      mock.patch.object(v, "_clipboard_marker", None),
                      mock.patch.object(ctypes, "WinDLL", create=True,
                                        side_effect={"user32": u, "kernel32": k}.__getitem__)):
            patch.start()
            self.addCleanup(patch.stop)

    def test_exclusions_before_text_and_normal_cli_cleanup(self):
        def copy():
            self.assertTrue(v._copy_to_clipboard("test"))
            self.assertEqual(list(self.formats), [100, 101, 13])
            self.assertEqual(self.blocks[self.formats[101]].raw, b"\0" * 4)
            self.assertEqual(self.blocks[self.formats[13]].raw, "test\0".encode("utf-16-le"))
        with mock.patch.object(v, "_menu_loop", copy), mock.patch.object(v, "_setup_logging"), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(v.main([]), 0)
        self.assertFalse(self.formats)
        self.k.GlobalFree.assert_not_called()

    def test_busy_clipboard_and_failed_transfers(self):
        self.u.OpenClipboard.return_value = False
        self.assertFalse(v._copy_to_clipboard("test"))
        self.k.GlobalAlloc.assert_not_called()
        self.u.OpenClipboard.return_value = True
        for failed in (1, 2, 3):
            self.u.SetClipboardData.side_effect = [True] * (failed - 1) + [False]
            self.u.SetClipboardData.reset_mock()
            self.k.GlobalFree.reset_mock()
            self.assertFalse(v._copy_to_clipboard("test"))
            self.assertEqual(self.u.SetClipboardData.call_count, failed)
            self.k.GlobalFree.assert_called_once_with(self.u.SetClipboardData.call_args.args[1])
        self.k.GlobalLock.side_effect = lambda handle: None
        self.k.GlobalFree.reset_mock()
        self.assertFalse(v._copy_to_clipboard("test"))
        self.k.GlobalFree.assert_called_once_with(self.k.GlobalLock.call_args.args[0])

    def test_current_timer_clears_own_item(self):
        self.assertTrue(v._copy_to_clipboard("test"))
        with mock.patch.object(v.threading, "Thread") as thread:
            v._clear_clipboard_later(0)
        thread.call_args.kwargs["target"]()
        self.assertFalse(self.formats)

    def test_timer_and_exit_leave_new_clipboard_content_alone(self):
        self.assertTrue(v._copy_to_clipboard("old"))
        with mock.patch.object(v.threading, "Thread") as thread:
            v._clear_clipboard_later(0)
        self.assertTrue(v._copy_to_clipboard("new"))
        thread.call_args.kwargs["target"]()
        self.assertIn(13, self.formats)
        self.blocks[self.formats[100]].raw = b"another app data"
        v._clear_owned_clipboard()
        self.assertIn(13, self.formats)

    def test_panic_clears_before_immediate_exit(self):
        def exited(code):
            self.assertFalse(self.formats)
            raise SystemExit(code)
        with mock.patch.object(v, "_clear_terminal"), mock.patch.object(v, "secure_delete_dir"), \
             mock.patch.object(v, "_pause_or_panic", side_effect=lambda prompt, panic: panic()), \
             mock.patch.object(v.os, "_exit", side_effect=exited), mock.patch.object(v, "_clear_clipboard_later"), \
             mock.patch("builtins.input", side_effect=[":copy a.txt", ":q"]), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(SystemExit, "2"):
                v._view_in_memory(bytearray(archive({"a.txt": b"test"})))
        self.assertEqual(self.u.SetClipboardData.call_count, 3)
