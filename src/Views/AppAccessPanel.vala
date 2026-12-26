/*
 * SPDX-License-Identifier: LGPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

/**
 * Oculus Desktop: what apps that install services were allowed to keep (oculus-app-services), and takes it back.
 * Downstream only; remove if upstream gains an equivalent page.
 */
public class SecurityPrivacy.AppAccessPanel : Switchboard.SettingsPage {
    private const string NAME = "com.oculusdesktop.AppServices";
    private const string OBJECT = "/com/oculusdesktop/AppServices";

    private Gtk.ListBox list;

    public AppAccessPanel () {
        Object (
            description: _("Access apps keep on this computer. Removing it makes the app ask again."),
            icon: new ThemedIcon ("dialog-password"),
            title: _("App Access")
        );
    }

    construct {
        list = new Gtk.ListBox () {
            selection_mode = NONE,
            show_separators = true
        };
        list.set_placeholder (new Gtk.Label (_("No apps keep any access")) {
            margin_top = 12,
            margin_bottom = 12,
            wrap = true
        });

        child = new Gtk.Frame (null) { child = list, valign = START };
        show_end_title_buttons = true;

        map.connect (() => load.begin ());
    }

    private async void load () {
        try {
            var bus = yield Bus.get (BusType.SYSTEM);
            var reply = yield bus.call (NAME, OBJECT, NAME, "ListGrants", null, new VariantType ("(s)"),
                                        DBusCallFlags.NONE, -1);
            var grants = Json.from_string (reply.get_child_value (0).get_string ()).get_array ();

            // remove_all () would take the placeholder with it
            Gtk.ListBoxRow? old;
            while ((old = list.get_row_at_index (0)) != null) {
                list.remove (old);
            }
            foreach (unowned var node in grants.get_elements ()) {
                list.append (row (node.get_object ()));
            }
        } catch (Error e) {
            warning ("Could not list what apps keep: %s", e.message);
        }
    }

    private Gtk.Widget row (Json.Object grant) {
        var app_id = grant.get_string_member ("app");
        var policy = grant.get_string_member ("policy");
        var computer = grant.get_boolean_member ("computer");

        var box = new Gtk.Box (VERTICAL, 3) {
            hexpand = true
        };
        var app_name = line (grant.get_string_member ("app-name"));
        var bold = new Pango.AttrList ();
        bold.insert (Pango.attr_weight_new (BOLD));
        app_name.attributes = bold;
        box.append (app_name);

        if (computer) {
            box.append (line (_("Installed for everyone who uses this computer. Removing it stops its services.")));
        } else if (grant.has_member ("system") && grant.get_boolean_member ("system")) {
            // The system's words for what it does for the app
            box.append (line ("%s. %s".printf (grant.get_string_member ("name"),
                                                grant.get_string_member ("description"))));
        } else {
            // The app's own name and words for it
            box.append (line (_("The app says: %s. %s").printf (grant.get_string_member ("name"),
                                                                grant.get_string_member ("description"))));
        }

        foreach (unowned var node in grant.get_array_member ("capabilities").get_elements ()) {
            var capability = node.get_object ();
            box.append (line ("• %s (%s)".printf (power (capability.get_string_member ("id"),
                                                         capability.get_string_member ("words")),
                                                  capability.get_string_member ("id"))));
        }

        var time = grant.get_int_member ("time");
        if (time > 0) {
            var date = new DateTime.from_unix_local (time).format ("%x");
            box.append (line (_("Allowed by you on %s").printf (date), Granite.CssClass.DIM));
        }

        var remove = new Gtk.Button.with_label (computer ? _("Remove for Everyone…") : _("Remove")) {
            valign = CENTER
        };
        remove.clicked.connect (() => {
            remove.sensitive = false;
            revoke.begin (app_id, policy);
        });

        var row_box = new Gtk.Box (HORIZONTAL, 12) {
            margin_top = 12,
            margin_bottom = 12,
            margin_start = 12,
            margin_end = 12
        };
        row_box.append (box);
        row_box.append (remove);
        return new Gtk.ListBoxRow () {
            activatable = false,
            child = row_box
        };
    }

    private Gtk.Label line (string text, string css_class = "") {
        var label = new Gtk.Label (text) {
            wrap = true,
            xalign = 0
        };
        if (css_class != "") {
            label.add_css_class (css_class);
        }
        return label;
    }

    /* What a capability lets whoever holds it do, translated here; the service's words for one it doesn't know */
    private string power (string capability, string words) {
        switch (capability) {
            case "CAP_SYS_ADMIN":
                return _("Do anything an administrator can");
            case "CAP_SETUID":
            case "CAP_SETGID":
                return _("Act as any account, including the administrator");
            case "CAP_DAC_OVERRIDE":
                return _("Change files in its folders, whoever they belong to");
            case "CAP_DAC_READ_SEARCH":
                return _("Read files in its folders, whoever they belong to");
            case "CAP_CHOWN":
                return _("Change who owns files in its folders");
            case "CAP_FOWNER":
                return _("Change the permissions of files in its folders");
            case "CAP_NET_ADMIN":
                return _("Change how the computer connects to networks");
            case "CAP_NET_BIND_SERVICE":
                return _("Offer services on the network");
            default:
                return words;
        }
    }

    private async void revoke (string app_id, string policy) {
        try {
            var bus = yield Bus.get (BusType.SYSTEM);
            yield bus.call (NAME, OBJECT, NAME, "RevokeGrant", new Variant ("(ss)", app_id, policy), null,
                            DBusCallFlags.ALLOW_INTERACTIVE_AUTHORIZATION, int.MAX);
        } catch (Error e) {
            // Turned down at the password prompt, most likely
            warning ("Could not remove access of %s: %s", app_id, e.message);
        }
        yield load ();
    }
}
