/*
 * SPDX-License-Identifier: LGPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

/**
 * Oculus Desktop: the kernel settings that Easy Anti-Cheat asks for, as one switch. The change is made by
 * oculus-game-protection, which owns exactly these arguments, and takes effect after a restart.
 * Downstream only; remove if upstream gains an equivalent page.
 */
public class SecurityPrivacy.GameProtectionPanel : Switchboard.SettingsPage {
    private const string HELPER = "/usr/libexec/oculus-game-protection";

    private Adw.Banner restart_banner;
    private Adw.Banner error_banner;
    private Gtk.Label detail_label;
    private Gtk.ListBox checks;
    private bool loading = true;

    // Where /sys and /dev are looked for; tests point it at a folder of their own
    internal static string system_root = "";

    public GameProtectionPanel () {
        Object (
            activatable: true,
            description: _("Settings that games with Easy Anti-Cheat, such as Fortnite, need"),
            icon: new ThemedIcon ("preferences-system-privacy"),
            title: _("Game Protection")
        );
    }

    construct {
        restart_banner = new Adw.Banner (_("Restart to finish")) {
            button_label = _("Restart Now"),
            revealed = false
        };
        restart_banner.button_clicked.connect (restart);

        error_banner = new Adw.Banner ("") {
            button_label = _("Dismiss"),
            revealed = false
        };
        error_banner.button_clicked.connect (() => error_banner.revealed = false);

        detail_label = new Gtk.Label (
            _("Games that use Easy Anti-Cheat, such as Fortnite, need Linux to refuse changes to itself while they run. This turns on kernel lockdown, memory protection for devices and stops other programs from replacing the running kernel.\n\nWhile it is on, this computer can't hibernate and won't load drivers that are not signed. It takes effect after a restart, and you can turn it off here at any time.")
        ) {
            wrap = true,
            xalign = 0,
            margin_bottom = 12
        };

        checks = new Gtk.ListBox () {
            selection_mode = NONE
        };
        checks.add_css_class ("boxed-list");
        add_check (_("Secure Boot"), secure_boot_state (),
                   _("Turn it on in the firmware settings, with keys from the system, not your own"));
        add_check (_("Security chip (TPM 2.0)"), tpm_state (), _("Turn it on in the firmware settings"));
        add_check (_("Device memory protection (IOMMU)"), iommu_state (), _("Turn it on in the firmware settings"));

        var box = new Gtk.Box (VERTICAL, 6);
        box.append (restart_banner);
        box.append (error_banner);
        box.append (detail_label);
        box.append (new Granite.HeaderLabel (_("What the firmware must provide")));
        box.append (checks);
        box.append (new Gtk.Label (_("These can only be changed in the firmware settings, which you reach at startup. Games may refuse to start without them.")) {
            wrap = true,
            xalign = 0,
            margin_top = 6,
            css_classes = { "dim-label" }
        });

        child = box;
        show_end_title_buttons = true;

        status_switch.tooltip_text = _("Protect against cheating");
        status_switch.notify["active"].connect (() => {
            if (!loading) {
                change.begin (status_switch.active);
            }
        });
        refresh.begin ();
    }

    private void add_check (string title, bool? ok, string advice) {
        var row = new Adw.ActionRow () {
            title = title,
            subtitle = ok == true ? _("On") : (ok == false ? advice : _("Can't tell"))
        };
        row.add_prefix (new Gtk.Image.from_icon_name (ok == true ? "emblem-ok-symbolic"
            : (ok == false ? "dialog-warning-symbolic" : "dialog-question-symbolic")));
        checks.append (row);
    }

    private static bool? secure_boot_state () {
        if (!FileUtils.test (system_root + "/sys/firmware/efi", FileTest.IS_DIR)) {
            return false;
        }

        try {
            Dir dir = Dir.open (system_root + "/sys/firmware/efi/efivars");
            string? name;
            while ((name = dir.read_name ()) != null) {
                if (name.has_prefix ("SecureBoot-")) {
                    uint8[] data;
                    FileUtils.get_data (Path.build_filename (system_root + "/sys/firmware/efi/efivars", name), out data);
                    return data.length > 0 && data[data.length - 1] == 1;
                }
            }
        } catch (Error e) {
            return null;
        }

        return null;
    }

    private static bool? tpm_state () {
        return FileUtils.test (system_root + "/dev/tpmrm0", FileTest.EXISTS) || FileUtils.test (system_root + "/sys/class/tpm/tpm0", FileTest.EXISTS);
    }

    private static bool? iommu_state () {
        try {
            var dir = Dir.open (system_root + "/sys/kernel/iommu_groups");
            return dir.read_name () != null;
        } catch (Error e) {
            return false;
        }
    }

    private async string run_helper (string argument) throws Error {
        var process = new Subprocess (SubprocessFlags.STDOUT_PIPE | SubprocessFlags.STDERR_PIPE,
                                      "pkexec", HELPER, argument);
        string? output;
        string? errors;
        yield process.communicate_utf8_async (null, null, out output, out errors);
        if (process.get_if_exited () && process.get_exit_status () == 126) {
            throw new IOError.CANCELLED ("");
        }

        if (!process.get_successful ()) {
            throw new IOError.FAILED ((errors ?? "").strip ());
        }

        return output ?? "";
    }

    private void show_state (string state) {
        loading = true;
        status_switch.active = state == "on" || state == "pending-on";
        loading = false;

        switch (state) {
            case "on":
                status_type = SUCCESS;
                status = _("On");
                break;
            case "pending-on":
                status_type = WARNING;
                status = _("On after restart");
                break;
            case "pending-off":
                status_type = WARNING;
                status = _("Off after restart");
                break;
            default:
                status_type = OFFLINE;
                status = _("Off");
                break;
        }

        restart_banner.revealed = state.has_prefix ("pending");
    }

    private async void refresh () {
        try {
            var parser = new Json.Parser ();
            parser.load_from_data (yield run_helper ("status"));
            show_state (parser.get_root ().get_object ().get_string_member ("state"));
        } catch (Error e) {
            loading = true;
            status_switch.active = false;
            status_switch.sensitive = false;
            loading = false;
            status_type = ERROR;
            status = _("Can't tell");
        }
    }

    private async void change (bool enable) {
        status_switch.sensitive = false;
        try {
            var parser = new Json.Parser ();
            parser.load_from_data (yield run_helper (enable ? "on" : "off"));
            error_banner.revealed = false;
            show_state (parser.get_root ().get_object ().get_string_member ("state"));
        } catch (Error e) {
            if (!(e is IOError.CANCELLED)) {
                error_banner.title = e.message;
                error_banner.revealed = true;
            }
            yield refresh ();
        }

        status_switch.sensitive = true;
    }

    private void restart () {
        try {
            var bus = Bus.get_sync (BusType.SYSTEM);
            bus.call_sync ("org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager",
                           "Reboot", new Variant ("(b)", true), null, DBusCallFlags.NONE, -1);
        } catch (Error e) {
            error_banner.title = e.message;
            error_banner.revealed = true;
        }
    }
}
