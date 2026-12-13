/*
 * SPDX-License-Identifier: LGPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

/**
 * Oculus Desktop: turns app remote control off, and takes back access that apps were told to remember.
 * Downstream only; remove if upstream gains an equivalent page.
 */
public class SecurityPrivacy.RemoteControlPanel : Switchboard.SettingsPage {
    private const string PORTAL_SCHEMA = "com.oculusdesktop.portals.remote-desktop";
    private const string ENABLED_KEY = "remote-desktop-enabled";
    private const string PERMISSIONS_TABLE = "remote-desktop";

    private PermissionStore? permission_store;
    private Gtk.ListBox app_list;

    public RemoteControlPanel () {
        // Without the portal's settings there is nothing for the switch to do
        var schema = SettingsSchemaSource.get_default ().lookup (PORTAL_SCHEMA, true);

        Object (
            activatable: schema != null,
            description: _("Apps must ask before they control this computer"),
            icon: new ThemedIcon ("preferences-system-privacy-remote-control"),
            title: _("Remote Control")
        );
    }

    construct {
        // Our icon is only in this plug's resources, which Settings does not search by itself
        Gtk.IconTheme.get_for_display (Gdk.Display.get_default ()).add_resource_path ("/io/elementary/settings/icons");

        app_list = new Gtk.ListBox () {
            selection_mode = NONE
        };
        app_list.set_placeholder (new Gtk.Label (_("No apps have saved access")) {
            margin_top = 12,
            margin_bottom = 12
        });

        var box = new Gtk.Box (VERTICAL, 6);
        box.append (new Granite.HeaderLabel (_("Allowed without asking again")));
        box.append (new Gtk.Frame (null) { child = app_list });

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
            if (table == PERMISSIONS_TABLE) {
                load ();
            }
        });
        load ();
    }

    // Each entry in the table is one remembered choice. Show one row per app, however many it has.
    private void load () {
        var entries = new HashTable<string, GenericArray<string>> (str_hash, str_equal);

        try {
            foreach (unowned var id in permission_store.list (PERMISSIONS_TABLE)) {
                Variant permissions, data;
                permission_store.lookup (PERMISSIONS_TABLE, id, out permissions, out data);

                var iter = permissions.iterator ();
                unowned string app_id;
                unowned string[] app_permissions;
                while (iter.next ("{&s^a&s}", out app_id, out app_permissions)) {
                    if (!entries.contains (app_id)) {
                        entries[app_id] = new GenericArray<string> ();
                    }
                    entries[app_id].add (id);
                }
            }
        } catch (Error e) {
            // The table does not exist until something is remembered
            debug ("Could not read the permissions: %s", e.message);
        }

        // remove_all () would take the placeholder with it
        Gtk.ListBoxRow? row;
        while ((row = app_list.get_row_at_index (0)) != null) {
            app_list.remove (row);
        }
        entries.foreach ((app_id, ids) => app_list.append (create_row (app_id, ids)));
    }

    private Gtk.Widget create_row (string app_id, GenericArray<string> ids) {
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
            try {
                for (uint i = 0; i < ids.length; i++) {
                    permission_store.delete (PERMISSIONS_TABLE, ids[i]);
                }
            } catch (Error e) {
                warning ("Could not remove access: %s", e.message);
            }
            load ();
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
}
