# SPDX-FileCopyrightText: 2026 Oculus Desktop Project
# SPDX-License-Identifier: GPL-3.0-or-later
"""The game protection helper's decisions, with bootc recorded instead of run."""
import importlib.machinery
import importlib.util
import json
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
loader = importlib.machinery.SourceFileLoader("helper", os.path.join(HERE, "..", "helper", "oculus-game-protection"))
helper = importlib.util.module_from_spec(importlib.util.spec_from_loader("helper", loader))
loader.exec_module(helper)

ARGS = " ".join(helper.ARGUMENTS)


class Bootc:
    def __init__(self, staged=False, subcommand=True):
        self.calls, self.staged, self.subcommand = [], staged, subcommand

    def __call__(self, argv):
        self.calls.append(argv)
        if argv[:3] == ["bootc", "loader-entries", "set-options-for-source"] and "--help" in argv and not self.subcommand:
            raise helper.Refused("unrecognized subcommand")
        if argv[:2] == ["bootc", "status"]:
            return json.dumps({"status": {"staged": {"image": {}} if self.staged else None}})
        return ""

    def changes(self):
        return [c for c in self.calls if "--source" in c]


class Protection(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.cmdline = os.path.join(self.dir.name, "cmdline")
        self.state = os.path.join(self.dir.name, "state", "wanted")

    def boot(self, text):
        with open(self.cmdline, "w") as handle:
            handle.write(text + "\n")

    def status(self):
        return helper.status(self.cmdline, self.state)["state"]

    def change(self, switch, bootc):
        return helper.change(switch, bootc, self.cmdline, self.state)["state"]

    def test_off_when_none_of_the_arguments_run(self):
        self.boot("BOOT_IMAGE=/vmlinuz root=UUID=1 quiet lockdown=integrity")
        self.assertEqual(self.status(), "off")

    def test_on_needs_all_four(self):
        self.boot("quiet " + ARGS)
        self.assertEqual(self.status(), "on")

    def test_turning_on_sets_the_four_for_one_source_and_is_pending(self):
        self.boot("quiet")
        bootc = Bootc()
        self.assertEqual(self.change("on", bootc), "pending-on")
        self.assertEqual(bootc.changes(), [["bootc", "loader-entries", "set-options-for-source", "--source",
                                            "oculus-game-protection", "--options", ARGS]])

    def test_turning_off_drops_the_source_and_nothing_else(self):
        self.boot("quiet " + ARGS)
        bootc = Bootc()
        self.assertEqual(self.change("off", bootc), "pending-off")
        self.assertEqual(bootc.changes(), [["bootc", "loader-entries", "set-options-for-source", "--source",
                                            "oculus-game-protection"]])

    def test_after_the_restart_it_is_simply_on(self):
        self.boot("quiet")
        self.change("on", Bootc())
        self.boot("quiet " + ARGS)
        self.assertEqual(self.status(), "on")

    def test_nothing_to_do_when_already_so(self):
        self.boot("quiet " + ARGS)
        bootc = Bootc()
        self.assertEqual(self.change("on", bootc), "on")
        self.assertEqual(bootc.changes(), [])

    def test_a_waiting_update_is_not_replaced(self):
        self.boot("quiet")
        with self.assertRaisesRegex(helper.Refused, "waiting"):
            self.change("on", Bootc(staged=True))

    def test_our_own_waiting_change_can_be_taken_back(self):
        self.boot("quiet")
        self.change("on", Bootc())
        bootc = Bootc(staged=True)
        self.assertEqual(self.change("off", bootc), "off")
        self.assertEqual(len(bootc.changes()), 1)

    def test_an_old_bootc_is_refused_plainly(self):
        self.boot("quiet")
        with self.assertRaisesRegex(helper.Refused, "cannot set kernel arguments"):
            self.change("on", Bootc(subcommand=False))

    def test_only_on_and_off(self):
        with self.assertRaises(helper.Refused):
            helper.change("maybe", Bootc(), self.cmdline, self.state)


if __name__ == "__main__":
    unittest.main()
