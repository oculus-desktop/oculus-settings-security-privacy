// -*- Mode: vala; indent-tabs-mode: nil; tab-width: 4 -*-
/*-
 * Copyright (c) 2014-2018 elementary LLC. (https://elementary.io)
 * Copyright (c) 2026 Oculus Desktop Project
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 3 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this program; if not, write to the
 * Free Software Foundation, Inc., 51 Franklin Street, Fifth Floor,
 * Boston, MA 02110-1301 USA
 *
 * Authored by: Corentin Noël <tintou@mailoo.org>
 */

/* History: whether the computer remembers what is done, what it remembers, and forgetting it */
public class SecurityPrivacy.TrackPanel : Switchboard.SettingsPage {
    private const uint LIMIT = 500;

    private class Entry {
        public string kind;
        public string url;
        public string title;
        public string source;
        public string app;
        public string app_name;
        public int64 time;
    }

    private GLib.Settings privacy;
    private SecurityPrivacy.Activity? activity = null;

    private Gtk.Stack stack;
    private Granite.Placeholder disabled;
    private Granite.Placeholder unavailable;
    private Gtk.Label managed_label;
    private Gtk.ListBox history_list;
    private Gtk.ListBox apps_list;
    private Gtk.Button clear_button;

    private bool managed = false;
    private bool filling = false;
    private bool loading = false;
    private bool load_again = false;

    public TrackPanel () {
        Object (
            activatable: true,
            description: _("%s can keep a history of what you watch, visit and open, for this page and for finding things again. It is never sent to third parties.").printf (get_operating_system_name ()),
            icon: new ThemedIcon ("document-open-recent"),
            title: _("History")
        );
    }

    construct {
        privacy = new GLib.Settings ("org.gnome.desktop.privacy");

        disabled = new Granite.Placeholder (_("History Is Disabled")) {
            description = _("Nothing new is being recorded. Apps may still keep their own records, such as browser history.")
        };
        unavailable = new Granite.Placeholder (_("History Can't Be Read")) {
            description = ""
        };

        managed_label = new Gtk.Label (_("Managed by your parent. Only they can turn history off or clear it, from their own computer.")) {
            wrap = true,
            xalign = 0,
            visible = false
        };
        managed_label.add_css_class (Granite.CssClass.DIM);

        history_list = new Gtk.ListBox () {
            selection_mode = NONE
        };
        history_list.add_css_class (Granite.CssClass.CARD);
        history_list.set_placeholder (new Gtk.Label (_("Nothing has been recorded yet.")) {
            margin_top = 24,
            margin_bottom = 24
        });
        history_list.row_activated.connect ((row) => open_entry (row));

        apps_list = new Gtk.ListBox () {
            selection_mode = NONE
        };
        apps_list.add_css_class (Granite.CssClass.CARD);

        var content = new Gtk.Box (VERTICAL, 12);
        content.append (new Granite.HeaderLabel (_("Recent Activity")) {
            secondary_text = _("The last four weeks")
        });
        content.append (history_list);
        content.append (new Granite.HeaderLabel (_("Apps")) {
            secondary_text = _("Turning an app off also forgets what it recorded."),
            margin_top = 12
        });
        content.append (apps_list);

        var scrolled = new Gtk.ScrolledWindow () {
            child = content,
            hscrollbar_policy = NEVER,
            vexpand = true
        };

        stack = new Gtk.Stack () {
            vhomogeneous = false
        };
        stack.add_child (scrolled);
        stack.add_child (disabled);
        stack.add_child (unavailable);

        var box = new Gtk.Box (VERTICAL, 12);
        box.append (managed_label);
        box.append (stack);

        child = box;
        show_end_title_buttons = true;

        clear_button = add_button (_("Clear History…"));
        clear_button.clicked.connect (() => {
            var clear_dialog = new Widgets.ClearUsageDialog (activity) {
                modal = true,
                transient_for = (Gtk.Window) get_root ()
            };
            clear_dialog.present ();
        });

        status_switch.notify["active"].connect (() => {
            if (!filling && !managed) {
                privacy.set_boolean ("remember-recent-files", status_switch.active);
                privacy.set_boolean ("remember-app-usage", status_switch.active);
            }
            update_status ();
        });
        privacy.changed["remember-recent-files"].connect (() => load.begin ());

        map.connect (() => load.begin ());
        connect_service.begin ();
    }

    private static string get_operating_system_name () {
        return Environment.get_os_info (GLib.OsInfoKey.NAME) ?? _("Your system");
    }

    private async void connect_service () {
        try {
            activity = yield SecurityPrivacy.Activity.get_default ();
            activity.changed.connect (() => {
                if (get_mapped ()) {
                    load.begin ();
                }
            });
        } catch (Error e) {
            warning ("No activity service: %s", e.message);
        }
        yield load ();
    }

    private void update_status () {
        if (status_switch.active) {
            status_type = SUCCESS;
            status = managed ? _("Enabled by your parent") : _("Enabled");
        } else {
            status_type = OFFLINE;
            status = managed ? _("Turned off by your parent") : _("Disabled");
        }
    }

    private static string text (HashTable<string, Variant> table, string name) {
        var value = table[name];
        return value != null ? value.get_string () : "";
    }

    private async void load () {
        if (loading) {
            load_again = true;
            return;
        }
        loading = true;
        do {
            load_again = false;
            yield fill ();
        } while (load_again);
        loading = false;
    }

    private async void fill () {
        var record = privacy.get_boolean ("remember-recent-files");
        var entries = new GenericArray<Entry> ();
        string[] excluded = {};
        string? problem = null;
        managed = false;

        if (activity == null) {
            problem = _("The history service is not installed.");
        } else {
            try {
                yield activity.get_state (out record, out managed);
                var events = yield activity.get_events (0, int64.MAX, LIMIT);
                foreach (unowned var table in events) {
                    var time = table["time"];
                    entries.add (new Entry () {
                        kind = text (table, "kind"),
                        url = text (table, "url"),
                        title = text (table, "title"),
                        source = text (table, "source"),
                        app = text (table, "app"),
                        app_name = text (table, "app-name"),
                        time = time != null ? time.get_int64 () : 0
                    });
                }
                excluded = yield activity.get_excluded ();
            } catch (Error e) {
                DBusError.strip_remote_error (e);
                problem = e.message;
            }
        }

        filling = true;
        status_switch.active = record;
        status_switch.sensitive = !managed;
        filling = false;
        managed_label.visible = managed;
        clear_button.sensitive = activity != null && !managed;
        update_status ();

        if (problem != null) {
            unavailable.description = problem;
            stack.visible_child = unavailable;
            return;
        }
        // What a parent's account recorded before history was turned off stays visible
        stack.visible_child = !record && entries.length == 0 ? (Gtk.Widget) disabled : stack.get_first_child ();
        fill_history (entries);
        fill_apps (entries, excluded);
    }

    private static string day_name (DateTime time) {
        var now = new DateTime.now_local ();
        var date = time.format ("%F");
        if (date == now.format ("%F")) {
            return _("Today");
        }
        if (date == now.add_days (-1).format ("%F")) {
            return _("Yesterday");
        }
        return time.format (Granite.DateTime.get_default_date_format (true, true, false));
    }

    private static string kind_icon (string kind) {
        switch (kind) {
            case "video":
                return "video-x-generic";
            case "webpage":
                return "text-html";
            case "folder":
                return "folder";
            case "application":
                return "application-default-icon";
            default:
                return "text-x-generic";
        }
    }

    /* An app that was opened is shown with its own icon */
    private static Icon entry_icon (Entry entry) {
        if (entry.kind == "application") {
            var info = new DesktopAppInfo (entry.url.replace ("application://", ""));
            if (info != null && info.get_icon () != null) {
                return info.get_icon ();
            }
        }
        return new ThemedIcon (kind_icon (entry.kind));
    }

    private static string app_label (Entry entry) {
        return entry.app_name != "" ? entry.app_name : entry.app;
    }

    private void fill_history (GenericArray<Entry> entries) {
        // remove_all () would take the placeholder with it
        Gtk.ListBoxRow? old;
        while ((old = history_list.get_row_at_index (0)) != null) {
            history_list.remove (old);
        }
        var clock = new GLib.Settings ("org.gnome.desktop.interface").get_string ("clock-format");
        var format = Granite.DateTime.get_default_time_format (clock == "12h", false);
        var day = "";

        for (int i = 0; i < entries.length; i++) {
            unowned var entry = entries[i];
            var time = new DateTime.from_unix_local (entry.time);
            var this_day = day_name (time);
            if (this_day != day) {
                day = this_day;
                history_list.append (new Gtk.ListBoxRow () {
                    child = new Granite.HeaderLabel (day) { margin_start = 6 },
                    activatable = false,
                    selectable = false
                });
            }

            var title = new Gtk.Label (entry.title != "" ? entry.title : entry.url) {
                xalign = 0,
                hexpand = true,
                ellipsize = END
            };
            // An app's own row is already headed by its name
            var details = entry.kind == "application" ? _("Opened") : app_label (entry);
            if (entry.source != "") {
                details = "%s · %s".printf (entry.source, details);
            }
            var subtitle = new Gtk.Label (details) {
                xalign = 0,
                ellipsize = END
            };
            subtitle.add_css_class (Granite.CssClass.DIM);
            var when = new Gtk.Label (time.format (format));
            when.add_css_class (Granite.CssClass.DIM);

            var grid = new Gtk.Grid () {
                column_spacing = 12,
                margin_top = 6,
                margin_bottom = 6,
                margin_start = 6,
                margin_end = 6
            };
            grid.attach (new Gtk.Image.from_gicon (entry_icon (entry)) { pixel_size = 32 }, 0, 0, 1, 2);
            grid.attach (title, 1, 0);
            grid.attach (subtitle, 1, 1);
            grid.attach (when, 2, 0, 1, 2);

            var row = new Gtk.ListBoxRow () {
                child = grid,
                activatable = entry.kind != "application"
            };
            row.tooltip_text = entry.url;
            row.set_data<string> ("url", entry.url);
            history_list.append (row);
        }
    }

    private void open_entry (Gtk.ListBoxRow row) {
        var url = row.get_data<string> ("url");
        if (url != null) {
            new Gtk.UriLauncher (url).launch.begin ((Gtk.Window) get_root (), null);
        }
    }

    private void fill_apps (GenericArray<Entry> entries, string[] excluded) {
        apps_list.remove_all ();
        var names = new HashTable<string, string> (str_hash, str_equal);
        var apps = new GenericArray<string> ();
        for (int i = 0; i < entries.length; i++) {
            unowned var entry = entries[i];
            if (!(entry.app in names)) {
                names[entry.app] = app_label (entry);
                apps.add (entry.app);
            }
        }
        foreach (unowned var app in excluded) {
            if (!(app in names)) {
                var info = new DesktopAppInfo (app.has_suffix (".desktop") ? app : app + ".desktop");
                names[app] = info != null ? info.get_display_name () : app;
                apps.add (app);
            }
        }
        apps.sort_with_data ((a, b) => names[a].collate (names[b]));

        string[] left_out = excluded;
        foreach (unowned var app in apps.data) {
            var toggle = new Gtk.Switch () {
                active = !(app in left_out),
                sensitive = !managed,
                valign = CENTER
            };
            var label = new Gtk.Label (names[app]) {
                xalign = 0,
                hexpand = true,
                mnemonic_widget = toggle
            };
            var box = new Gtk.Box (HORIZONTAL, 12) {
                margin_top = 6,
                margin_bottom = 6,
                margin_start = 6,
                margin_end = 6
            };
            box.append (label);
            box.append (toggle);
            apps_list.append (new Gtk.ListBoxRow () { child = box, activatable = false });

            var id = app;
            toggle.notify["active"].connect (() => set_excluded.begin (id, !toggle.active));
        }
    }

    private async void set_excluded (string app, bool exclude) {
        try {
            string[] apps = {};
            var current = yield activity.get_excluded ();
            foreach (unowned var each in current) {
                if (each != app) {
                    apps += each;
                }
            }
            if (exclude) {
                apps += app;
            }
            yield activity.set_excluded (apps);
        } catch (Error e) {
            warning ("Could not change which apps are recorded: %s", e.message);
            load.begin ();
        }
    }
}
