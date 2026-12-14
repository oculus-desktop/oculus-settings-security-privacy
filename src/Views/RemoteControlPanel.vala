/*
 * SPDX-License-Identifier: LGPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

/**
 * Oculus Desktop: turns app remote control off, and takes back the screen sharing and control that apps
 * were told to remember.
 * Downstream only; remove if upstream gains an equivalent page.
 */
public class SecurityPrivacy.RemoteControlPanel : Switchboard.SettingsPage {
    private const string PORTAL_SCHEMA = "com.oculusdesktop.portals.remote-desktop";
    private const string ENABLED_KEY = "remote-desktop-enabled";
    // xdg-desktop-portal keeps the choices apps asked it to remember, the Pantheon portal the "Always allow" ones
    private const string[] CONTROL_TABLES = { "oculus-remote-desktop-always", "remote-desktop" };
    private const string[] SHARING_TABLES = { "oculus-screencast-always", "screencast" };

    private PermissionStore? permission_store;
    private Gtk.ListBox control_list;
    private Gtk.ListBox sharing_list;

    public RemoteControlPanel () {
        // Without the portal's settings there is nothing for the switch to do
        var schema = SettingsSchemaSource.get_default ().lookup (PORTAL_SCHEMA, true);

        Object (
            activatable: schema != null,
            description: _("Apps must ask before they share your screen or control this computer"),
            icon: new ThemedIcon ("preferences-system-privacy-remote-control"),
            title: _("Remote Control")
        );
    }

    construct {
        // Our icon is only in this plug's resources, which Settings does not search by itself
        Gtk.IconTheme.get_for_display (Gdk.Display.get_default ()).add_resource_path ("/io/elementary/settings/icons");

        control_list = create_list (_("No apps can control this computer without asking"));
        sharing_list = create_list (_("No apps can share your screen without asking"));

        var box = new Gtk.Box (VERTICAL, 6);
        box.append (new Granite.HeaderLabel (_("Control this computer without asking")));
        box.append (new Gtk.Frame (null) { child = control_list });
        box.append (new Granite.HeaderLabel (_("Share your screen without asking")) { margin_top = 12 });
        box.append (new Gtk.Frame (null) { child = sharing_list });

        child = new Gtk.ScrolledWindow () {
            child = box,
            hexpand = true,
            vexpand = true,
            hscrollbar_policy = NEVER
        };
        show_end_title_buttons = true;

        if (activatable) {
            var settings = new Settings (PORTAL_SCHEMA);
            settings.bind (ENABLED_KEY, status_switch, "active", DEFAULT);
            status_switch.tooltip_text = _("Allow apps to control this computer");
            status_switch.notify["active"].connect (update_status);
            update_status ();
        }

        connect_store.begin ();
    }

    private Gtk.ListBox create_list (string placeholder) {
        var list = new Gtk.ListBox () {
            selection_mode = NONE
        };
        list.set_placeholder (new Gtk.Label (placeholder) {
            margin_top = 12,
            margin_bottom = 12,
            wrap = true
        });

        return list;
    }

    private void update_status () {
        if (status_switch.active) {
            status_type = SUCCESS;
            status = _("Apps can ask to control this computer");
        } else {
            status_type = OFFLINE;
            status = _("Apps cannot control this computer");
        }
    }

    private async void connect_store () {
        try {
            permission_store = yield Bus.get_proxy (
                BusType.SESSION,
                "org.freedesktop.impl.portal.PermissionStore",
                "/org/freedesktop/impl/portal/PermissionStore"
            );
        } catch (IOError e) {
            warning ("Unable to reach the permission store: %s", e.message);
            return;
        }

        permission_store.changed.connect ((table) => {
            if (table in CONTROL_TABLES) {
                load (control_list, CONTROL_TABLES);
            } else if (table in SHARING_TABLES) {
                load (sharing_list, SHARING_TABLES);
            }
        });
        load (control_list, CONTROL_TABLES);
        load (sharing_list, SHARING_TABLES);
    }

    // Each entry in a table is one remembered choice. Show one row per app, however many it has.
    private void load (Gtk.ListBox app_list, string[] tables) {
        var entries = new HashTable<string, GenericArray<Entry>> (str_hash, str_equal);

        foreach (unowned var table in tables) {
            try {
                foreach (unowned var id in permission_store.list (table)) {
                    Variant permissions, data;
                    permission_store.lookup (table, id, out permissions, out data);

                    var iter = permissions.iterator ();
                    unowned string app_id;
                    unowned string[] app_permissions;
                    while (iter.next ("{&s^a&s}", out app_id, out app_permissions)) {
                        if (!entries.contains (app_id)) {
                            entries[app_id] = new GenericArray<Entry> ();
                        }
                        entries[app_id].add (new Entry (table, id));
                    }
                }
            } catch (Error e) {
                // A table does not exist until something is remembered
                debug ("Could not read the permissions: %s", e.message);
            }
        }

        // remove_all () would take the placeholder with it
        Gtk.ListBoxRow? row;
        while ((row = app_list.get_row_at_index (0)) != null) {
            app_list.remove (row);
        }
        entries.foreach ((app_id, app_entries) => app_list.append (create_row (app_list, tables, app_id, app_entries)));
    }

    private Gtk.Widget create_row (
        Gtk.ListBox app_list, string[] tables, string app_id, GenericArray<Entry> entries
    ) {
        var app_info = new DesktopAppInfo (app_id + ".desktop");

        var image = new Gtk.Image () {
            pixel_size = 32
        };
        if (app_info != null && app_info.get_icon () != null) {
            image.gicon = app_info.get_icon ();
        } else {
            image.icon_name = "application-default-icon";
        }

        var name = app_info != null ? app_info.get_display_name () : app_id;
        var label = new Gtk.Label (name) {
            ellipsize = END,
            hexpand = true,
            xalign = 0
        };

        var button = new Gtk.Button.with_label (_("Remove")) {
            tooltip_text = _("Ask again the next time %s wants access").printf (name),
            valign = CENTER
        };
        button.clicked.connect (() => {
            for (uint i = 0; i < entries.length; i++) {
                try {
                    permission_store.delete (entries[i].table, entries[i].id);
                } catch (Error e) {
                    warning ("Could not remove access: %s", e.message);
                }
            }
            load (app_list, tables);
        });

        var box = new Gtk.Box (HORIZONTAL, 12) {
            margin_top = 6,
            margin_end = 12,
            margin_bottom = 6,
            margin_start = 12
        };
        box.append (image);
        box.append (label);
        box.append (button);

        return new Gtk.ListBoxRow () {
            activatable = false,
            child = box
        };
    }

    private class Entry : Object {
        public string table { get; construct; }
        public string id { get; construct; }

        public Entry (string table, string id) {
            Object (table: table, id: id);
        }
    }
}
