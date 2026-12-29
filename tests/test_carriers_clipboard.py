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
        self.run_with(v.setup_decoy_mode, ["real", "other", "other"], ["REPLACE"])
        blob = self.read()
        self.assertEqual(v._decrypt_blob("real", blob), (payload, 1))
        self.assertEqual(v._decrypt_blob("other", blob)[1], 0)
        self.assertEqual((self.tmp / "vault.enc.bak").read_bytes(), original)

    def test_outer_password_alone_does_not_replace_inner_layer(self):
        original = self.save(self.dual())
        v.DECOY_SOURCE_DIR.mkdir()
        (v.DECOY_SOURCE_DIR / "new.txt").write_bytes(b"decoy")
        for answer in ("", "yes", "COPY"):
            self.run_with(v.setup_decoy_mode, ["outer"], [answer])
            self.assertEqual(v.VAULT_FILE.read_bytes(), original)
            self.assertFalse((self.tmp / "vault.enc.bak").exists())
        self.run_with(v.setup_decoy_mode, ["outer", "new", "new"], ["REPLACE"])
        backup = (self.tmp / "vault.enc.bak").read_bytes()
        self.assertEqual(backup, original)
        self.assertEqual(v._decrypt_blob("inner", v.split_stego_image(backup)[1])[1], 1)
        self.assertEqual(v._decrypt_blob("outer", self.read())[1], 1)

    def test_add_and_rebuild_check_final_counts_and_size_before_publication(self):
        new = self.tmp / "new.txt"
        new.write_bytes(b"abc")
        out = self.tmp / "copy.jpg"
        for items, limit in ((10000, v.MAX_ARCHIVE_BYTES), (1, 4)):
            old = archive({f"{i}.txt": b"xy" for i in range(items)})
            original = self.save(v._pack_vault_v3("test", v.reserve_edit_capacity(old), kdf=KDF))
            with self.subTest(items=items), mock.patch.object(v, "MAX_ARCHIVE_BYTES", limit), \
                 mock.patch.object(v, "_err") as error:
                self.run_with(v.add_files_mode, ["test"], ["", str(new), ""])
                self.run_with(lambda: v.rebuild_mode(out, added_inputs=[new]), ["test", ""], ["COPY"])
                self.assertEqual(error.call_count, 2)
                self.assertTrue(all("解压后总大小" in call.args[0] for call in error.call_args_list))
                self.assertEqual(v.VAULT_FILE.read_bytes(), original)
                self.assertFalse(out.exists())

    def test_merge_counts_only_winning_case_insensitive_name(self):
        with mock.patch.multiple(v, MAX_ARCHIVE_MEMBERS=1, MAX_ARCHIVE_BYTES=3):
            merged = v._merge_archives(archive({"A.txt": b"old"}), archive({"a.txt": b"new"}))
            with tarfile.open(fileobj=io.BytesIO(merged)) as tar:
                self.assertEqual(tar.getnames(), ["a.txt"])
                self.assertEqual(tar.extractfile("a.txt").read(), b"new")

    def test_interrupt_after_image_replacement_restores_or_reports_full_backup(self):
        original = self.save(self.dual())
        candidate = self.dual()
        write = v._write_ciphertext_temp
        for failure in ("none", "concurrent", "during_restore", "restore_failed", "second_interrupt"):
            def stage(path, suffix, data):
                if suffix == ".restore.enc":
                    if failure == "restore_failed":
                        raise OSError("synthetic")
                    if failure == "second_interrupt":
                        raise SystemExit(1)
                    if failure == "during_restore":
                        path.write_bytes(b"other")
                return write(path, suffix, data)

            def verify(data):
                self.assertEqual(data, candidate)
                if checked.call_count == 3:
                    if failure == "concurrent":
                        v.VAULT_FILE.write_bytes(b"other")
                    raise KeyboardInterrupt()

            checked = mock.Mock(side_effect=verify)
            v.VAULT_FILE.write_bytes(original)
            with self.subTest(failure=failure), mock.patch.object(v, "_write_ciphertext_temp", stage), \
                 mock.patch.object(v, "_err") as error, self.assertRaises(KeyboardInterrupt) as raised:
                v._commit_vault(v.VAULT_FILE, original, self.cover, candidate, checked)
            if failure == "none":
                self.assertEqual(v.VAULT_FILE.read_bytes(), original)
                self.assertEqual(list(self.tmp.iterdir()), [v.VAULT_FILE])
            else:
                recovery = self.tmp / raised.exception.recovery_copy
                self.assertIn(str(recovery), error.call_args.args[0])
                self.assertEqual(recovery.read_bytes(), original)
                if failure in ("concurrent", "during_restore"):
                    self.assertEqual(v.VAULT_FILE.read_bytes(), b"other")

    def test_last_moment_writer_is_preserved_on_save_and_rollback_retry(self):
        replace = v._replace_with_backup
        for rollback in (False, True):
            with self.subTest(rollback=rollback):
                old = self.save(self.dual())
                new = self.dual()
                other = v.pack_stego_image(b"other cover", self.dual())
                incoming = self.tmp / "incoming.jpg"
                incoming.write_bytes(other)
                attempts = []

                def contend(staged, path, displaced):
                    if staged.name.endswith(".restore.enc" if rollback else ".pending.enc"):
                        attempts.append(displaced)
                        if len(attempts) == 1:
                            busy = PermissionError("synthetic sharing violation")
                            busy.winerror = 32
                            raise busy
                        # The expected bytes have already been read on this retry.
                        incoming.replace(path)
                    replace(staged, path, displaced)

                verify = mock.Mock(side_effect=[None, None, ValueError("synthetic") if rollback else None])
                with mock.patch.object(v, "_replace_with_backup", contend), mock.patch.object(v, "_err") as error:
                    with self.assertRaises(v.VaultOperationError) as caught:
                        v._commit_vault(v.VAULT_FILE, old, self.cover, new, verify)
                self.assertEqual(len(attempts), 2)
                self.assertEqual(verify.call_count, 3 if rollback else 2)
                conflict = attempts[-1]
                self.assertTrue(conflict.is_absolute())
                self.assertEqual(caught.exception.conflict_copy, str(conflict))
                self.assertEqual(conflict.read_bytes(), other)
                self.assertTrue(any(str(conflict) in call.args[0] for call in error.call_args_list))
                self.assertEqual(v.VAULT_FILE.read_bytes(), old)
                self.assertEqual(caught.exception.code, "rollback_failed" if rollback else "vault_changed")
                if rollback:
                    self.assertEqual((self.tmp / caught.exception.recovery_copy).read_bytes(), old)

    def test_second_interrupt_during_status_probe_preserves_verified_original(self):
        original = self.save(self.dual())
        candidate = self.dual()
        replace = v._replace_with_backup
        exists = type(v.VAULT_FILE).exists
        events = []

        def interrupt_after_replace(staged, path, displaced):
            replace(staged, path, displaced)
            events.append("replaced")
            raise KeyboardInterrupt("first")

        def interrupt_probe(path):
            if events and path.name.endswith(".pending.enc"):
                events.append("probe")
                raise KeyboardInterrupt("second")
            return exists(path)

        with mock.patch.object(v, "_replace_with_backup", interrupt_after_replace), \
             mock.patch.object(type(v.VAULT_FILE), "exists", interrupt_probe), mock.patch.object(v, "_err") as error:
            with self.assertRaisesRegex(KeyboardInterrupt, "first") as caught:
                v._commit_vault(v.VAULT_FILE, original, self.cover, candidate, lambda data: None)
        self.assertEqual(events, ["replaced", "probe"])
        self.assertEqual(v.VAULT_FILE.read_bytes(), v.pack_stego_image(self.cover, candidate))
        recovery = self.tmp / caught.exception.recovery_copy
        self.assertEqual(recovery.read_bytes(), original)
        self.assertIn(str(recovery), error.call_args.args[0])

    def test_partial_system_replace_keeps_both_versions_and_reports_paths(self):
        original = self.save(self.dual())
        other = v.pack_stego_image(b"other cover", self.dual())

        def interrupted_move(staged, path, displaced):
            # ReplaceFileW error 1177: the old name moved, the staged file did not.
            path.write_bytes(other)
            path.rename(displaced)
            failure = OSError("synthetic partial replace")
            failure.winerror = 1177
            raise failure

        with mock.patch.object(v, "_replace_with_backup", interrupted_move), mock.patch.object(v, "_err") as error:
            with self.assertRaises(v.VaultOperationError) as caught:
                v._commit_vault(v.VAULT_FILE, original, self.cover, self.dual(), lambda data: None)
        for path, expected in ((caught.exception.recovery_copy, original), (caught.exception.conflict_copy, other)):
            self.assertEqual((self.tmp / path).read_bytes(), expected)
            self.assertTrue(any(path in call.args[0] for call in error.call_args_list))

    def test_save_failed_exposes_conflict_after_first_read_is_busy(self):
        old = self.save(self.dual())
        other = v.pack_stego_image(b"external", self.dual())
        replace = v._replace_with_backup
        read = type(v.VAULT_FILE).read_bytes
        saved = []
        blocked = False

        def race(staged, path, displaced):
            if staged.name.endswith(".pending.enc"):
                path.write_bytes(other)
                saved.append(displaced)
            replace(staged, path, displaced)

        def busy(path):
            nonlocal blocked
            if not blocked and saved and path == saved[0]:
                blocked = True
                failure = PermissionError("synthetic sharing violation")
                failure.winerror = 32
                raise failure
            return read(path)

        with mock.patch.object(v, "_replace_with_backup", race), mock.patch.object(v, "_err"), \
             mock.patch.object(type(v.VAULT_FILE), "read_bytes", busy), self.assertRaises(v.VaultOperationError) as caught:
            v._commit_vault(v.VAULT_FILE, old, self.cover, self.dual(), lambda data: None)
        self.assertTrue(blocked)
        self.assertEqual(caught.exception.code, "save_failed")
        self.assertIs(caught.exception.conflict_copy_pending, False)
        self.assertEqual(v.VAULT_FILE.read_bytes(), old)
        self.assertEqual(caught.exception.conflict_copy, str(saved[0].absolute()))
        self.assertEqual(v.Path(caught.exception.conflict_copy).read_bytes(), other)

    def test_interrupted_conflict_probe_preserves_path_and_reports_uncertainty(self):
        replace = v._replace_with_backup
        cls = type(v.VAULT_FILE)
        exists, stat = cls.exists, cls.stat
        for pending in (False, True):
            old = self.save(self.dual())
            other = v.pack_stego_image(b"external", self.dual())
            saved, probes = [], []

            def interrupt_save(staged, path, displaced):
                if staged.name.endswith(".pending.enc"):
                    path.write_bytes(other)
                    replace(staged, path, displaced)
                    saved.append(displaced)
                    raise KeyboardInterrupt("first")
                replace(staged, path, displaced)

            def interrupt_probe(path):
                if path in saved:
                    probes.append(path)
                    raise KeyboardInterrupt("second")
                return exists(path)

            def recheck(path, **kwargs):
                if pending and path in saved:
                    raise PermissionError("synthetic status unavailable")
                return stat(path, **kwargs)

            with self.subTest(pending=pending), mock.patch.object(v, "_replace_with_backup", interrupt_save), \
                 mock.patch.object(cls, "exists", interrupt_probe), mock.patch.object(cls, "stat", recheck), \
                 mock.patch.object(v, "_err") as error, self.assertRaises(KeyboardInterrupt) as caught:
                v._commit_vault(v.VAULT_FILE, old, self.cover, self.dual(), lambda data: None)
            self.assertEqual(probes, saved)
            self.assertEqual(v.VAULT_FILE.read_bytes(), old)
            self.assertEqual(str(caught.exception), "first")
            self.assertEqual(caught.exception.conflict_copy, str(saved[0].absolute()))
            self.assertEqual(v.Path(caught.exception.conflict_copy).read_bytes(), other)
            self.assertIs(caught.exception.conflict_copy_pending, pending)
            self.assertIn(caught.exception.conflict_copy, error.call_args.args[0])
            self.assertEqual("待核对" in error.call_args.args[0], pending)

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
        u.GetClipboardSequenceNumber.return_value = 42
        u.GetClipboardOwner.return_value = None
        u.IsClipboardFormatAvailable.side_effect = self.formats.__contains__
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

    def test_read_failures_retain_marker_for_retry(self):
        for dll, name in ((self.u, "GetClipboardData"), (self.k, "GlobalSize"), (self.k, "GlobalLock")):
            self.assertTrue(v._copy_to_clipboard("test"))
            marker = v._clipboard_marker
            with mock.patch.object(dll, name, return_value=0), mock.patch.object(v, "_warn") as warn:
                self.assertIs(v._clear_owned_clipboard(), False)
                warn.assert_called_once()
            self.assertIs(v._clipboard_marker, marker)
            self.assertIn(13, self.formats)
            self.assertTrue(v._clear_owned_clipboard())
            self.assertFalse(self.formats)

    def test_later_copy_or_missing_format_never_requests_delayed_data(self):
        for change in ("sequence", "owner", "missing"):
            self.u.GetClipboardSequenceNumber.return_value = 42
            self.u.GetClipboardOwner.return_value = None
            self.assertTrue(v._copy_to_clipboard("test"))
            self.blocks[self.formats[13]].raw = "next\0".encode("utf-16-le")
            if change == "sequence":
                self.u.GetClipboardSequenceNumber.return_value = 43
            elif change == "owner":
                self.u.GetClipboardOwner.return_value = 4321
            else:
                self.formats.pop(100)
            self.assertTrue(v._clear_owned_clipboard())
            self.u.GetClipboardData.assert_not_called()
            self.assertIn(13, self.formats)
            self.assertIsNone(v._clipboard_marker)

    def test_paste_does_not_prevent_cleanup(self):
        self.u.CreateWindowExW.return_value = 111
        self.u.GetClipboardSequenceNumber.side_effect = [42, 43, 43]
        self.u.GetClipboardOwner.side_effect = [111, None]
        self.assertTrue(v._copy_to_clipboard("test"))
        self.assertEqual(self.u.GetClipboardData(13), self.formats[13])
        self.assertTrue(v._clear_owned_clipboard())
        self.assertFalse(self.formats)

    def test_new_writer_immediately_after_close_is_not_adopted(self):
        self.u.GetClipboardSequenceNumber.side_effect = [42, 43, 43]
        self.u.GetClipboardOwner.return_value = None
        self.assertTrue(v._copy_to_clipboard("test"))
        self.assertTrue(v._clear_owned_clipboard())
        self.u.GetClipboardData.assert_not_called()
        self.assertIn(13, self.formats)

    def test_busy_panic_warning_survives_last_clear_and_is_flushed(self):
        self.assertTrue(v._copy_to_clipboard("test"))
        self.u.OpenClipboard.return_value = False
        stream = io.StringIO()
        stream.flush = mock.Mock()
        with mock.patch.object(v, "_clear_terminal", side_effect=lambda: print("clear")), \
             mock.patch.object(v, "secure_delete_dir"), mock.patch("builtins.input", return_value=":q"), \
             mock.patch.object(v, "_pause_or_panic", side_effect=lambda prompt, panic: panic()), \
             mock.patch.object(v.os, "_exit", side_effect=SystemExit(2)), mock.patch.object(v.time, "sleep"), \
             contextlib.redirect_stdout(stream), self.assertRaises(SystemExit):
            v._view_in_memory(bytearray(archive({"fixture.txt": b"test"})))
        self.assertEqual(self.u.OpenClipboard.call_count, 7)
        self.assertIn("未能确认剪贴板", stream.getvalue().rsplit("clear", 1)[1])
        stream.flush.assert_called_once()
        self.assertIn(13, self.formats)
