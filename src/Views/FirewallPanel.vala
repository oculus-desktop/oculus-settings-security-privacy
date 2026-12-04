/*-
 * Copyright (c) 2014-2025 elementary, Inc. (https://elementary.io)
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

public class SecurityPrivacy.FirewallPanel : Switchboard.SettingsPage {
    private Gtk.Frame frame;
    private Gtk.InfoBar stopped_infobar;
    private Gtk.InfoBar error_infobar;
    private Gtk.Label error_label;
    private Gtk.Button unlock_button;
    private Gtk.ListStore list_store;
    private Gtk.TreeView view;
    private bool loading = false;
    private bool unlocked = false;
    private Gtk.Button remove_button;
    private Settings settings;
    private Gee.HashMap<string, FirewallHelpers.Rule> disabled_rules;
    private Polkit.Permission? permission;

    private enum Columns {
        ACTION,
        PROTOCOL,
        DIRECTION,
        TO,
        FROM,
        V6,
        ENABLED,
        RULE,
        ZONE,
        PRIORITY,
        N_COLUMNS
    }

    public FirewallPanel () {
        Object (
            activatable: true,
            icon: new ThemedIcon ("network-firewall"),
            title: _("Firewall")
        );
    }

    construct {
        settings = new Settings ("io.elementary.settings.security-privacy");
        disabled_rules = new Gee.HashMap<string, FirewallHelpers.Rule> ();
        load_disabled_rules ();

        status_switch.sensitive = false;
        status_switch.notify["active"].connect (() => {
            if (!loading) {
                FirewallHelpers.set_status (status_switch.active);
                report_helper_errors ();
            }
            update_status ();
        });

        create_treeview ();

        unlock_button = add_button (_("Unlock"));
        unlock_button.clicked.connect (on_unlock_button_clicked);
    }

    private async void on_unlock_button_clicked () {
        var has_permission = yield get_permission ();
        if (!has_permission) {
            return;
        }

        unlock_button.sensitive = false;
        loading = true;
        status_switch.active = FirewallHelpers.get_status ();
        remove_button.sensitive = false;
        loading = false;
        status_switch.sensitive = true;
        unlocked = true;
        update_status ();
    }

    // firewalld authorizes its own D-Bus methods with polkit. "all" implies the config,
    // config.info, info, direct and policies actions that the calls in FirewallHelpers need,
    // so unlocking once here covers every later call (auth_admin_keep) without more prompts.
    private const string FIREWALLD_POLKIT_ACTION = "org.fedoraproject.FirewallD1.all";

    private async bool get_permission () {
        if (permission == null) {
            try {
                permission = yield new Polkit.Permission (
                    FIREWALLD_POLKIT_ACTION,
                    new Polkit.UnixProcess (Posix.getpid ())
                );
            } catch (Error e) {
                critical (e.message);
                show_error (_("Couldn't check the permission to change the firewall: %s").printf (e.message));
                return false;
            }
        }

        if (!permission.allowed) {
            try {
                yield permission.acquire_async ();
            } catch (Error e) {
                // The user dismissing the authentication dialog is not an error worth reporting
                if (!(e is GLib.IOError.CANCELLED) && !(e is GLib.IOError.FAILED_HANDLED)) {
                    critical (e.message);
                    show_error (_("Couldn't unlock the firewall settings: %s").printf (e.message));
                }

                return false;
            }
        }

        return true;
    }

    private void show_error (string message) {
        error_label.label = message;
        error_infobar.revealed = true;
    }

    // Shows (and clears) the last firewalld/systemd D-Bus failure, if any
    private void report_helper_errors () {
        if (FirewallHelpers.last_error != null) {
            show_error (_("The firewall couldn't be changed: %s").printf (FirewallHelpers.last_error));
            FirewallHelpers.last_error = null;
        }
    }

    private void load_disabled_rules () {
        disabled_rules = new Gee.HashMap<string, FirewallHelpers.Rule> ();
        string? to = "", to_ports = "", from = "", from_ports = "", zone = "", service = "";
        int action = 0, protocol = 0, direction = 0, version = 0, priority = 0;
        var rules = settings.get_value ("disabled-firewall-rules-v2");
        VariantIter iter = rules.iterator ();
        while (iter.next (
            "(ssssiiiissi)",
            ref to,
            ref to_ports,
            ref from,
            ref from_ports,
            ref action,
            ref protocol,
            ref direction,
            ref version,
            ref zone,
            ref service,
            ref priority
        )) {
            FirewallHelpers.Rule new_rule = new FirewallHelpers.Rule ();
            new_rule.to = to;
            new_rule.to_ports = to_ports;
            new_rule.from = from;
            new_rule.from_ports = from_ports;
            new_rule.action = (FirewallHelpers.Rule.Action)action;
            new_rule.protocol = (FirewallHelpers.Rule.Protocol)protocol;
            new_rule.direction = (FirewallHelpers.Rule.Direction)direction;
            new_rule.version = (FirewallHelpers.Rule.Version)version;
            new_rule.zone = zone;
            new_rule.service = service;
            new_rule.priority = priority;
            string hash = generate_hash_for_rule (new_rule);
            disabled_rules.set (hash, new_rule);
        }
    }

    private string generate_hash_for_rule (FirewallHelpers.Rule r) {
        return r.to +
               r.to_ports +
               r.from +
               r.from_ports +
               r.action.to_string () +
               r.protocol.to_string () +
               r.direction.to_string () +
               r.version.to_string () +
               r.zone +
               r.service +
               r.priority.to_string ();
    }

    private void show_rules () {
        list_store.clear ();
        remove_button.sensitive = false;
        foreach (var rule in FirewallHelpers.get_rules ()) {
            add_rule (rule);
        }

        load_disabled_rules ();
        foreach (var rule in disabled_rules.entries) {
            add_rule (rule.value, false, rule.key);
        }
    }

    private void disable_rule (FirewallHelpers.Rule rule) {
        save_disabled_rules (rule);
        FirewallHelpers.remove_rule (rule);
        report_helper_errors ();
    }

    private void enable_rule (string hash) {
        FirewallHelpers.add_rule (disabled_rules.get (hash));
        report_helper_errors ();
        delete_disabled_rule (hash);
    }

    private void delete_disabled_rule (string hash) {
        disabled_rules.unset (hash);
        save_disabled_rules ();
    }

    private void add_disabled_to_builder (VariantBuilder builder, FirewallHelpers.Rule rule) {
        builder.add ("(ssssiiiissi)", rule.to, rule.to_ports, rule.from, rule.from_ports,
                                      (int) rule.action, (int) rule.protocol, (int) rule.direction,
                                      (int) rule.version, rule.zone, rule.service, rule.priority);
    }

    private void save_disabled_rules (FirewallHelpers.Rule? additional_rule = null) {
        var builder = new VariantBuilder (new VariantType ("a(ssssiiiissi)"));
        foreach (var existing_rule in disabled_rules.values) {
            add_disabled_to_builder (builder, existing_rule);
        }
        if (additional_rule != null) {
            add_disabled_to_builder (builder, additional_rule);
        }
        settings.set_value ("disabled-firewall-rules-v2", builder.end ());
        load_disabled_rules ();
    }

    public void add_rule (FirewallHelpers.Rule rule, bool enabled = true, string hash = "") {
        string action = _("Unknown");
        switch (rule.action) {
            case ALLOW:
                action = _("Allow");
                break;
            case DENY:
                action = _("Deny");
                break;
            case REJECT:
                action = _("Reject");
                break;
        }

        string protocol = _("Unknown");
        switch (rule.protocol) {
            case UDP:
                protocol = "UDP";
                break;
            case TCP:
                protocol = "TCP";
                break;
            case BOTH:
                protocol = "TCP/UDP";
                break;
        }

        string direction = _("Unknown");
        if (rule.direction == IN) {
            direction = _("In");
        } else if (rule.direction == OUT) {
            direction = _("Out");
        }

        string version = _("Unknown");
        if (rule.version == IPV6) {
            version = "IPv6";
        } else if (rule.version == IPV4) {
            version = "IPv4";
        }

        string from = "";
        string to = "";
        if (rule.from_ports != "") {
            if (rule.from_ports.contains (":") || rule.from_ports.contains (",")) {
                from = _("%s Ports %s").printf (rule.from, rule.from_ports.replace (":", "-"));
            } else {
                from = _("%s Port %s").printf (rule.from, rule.from_ports.replace (":", "-"));
            }
        } else {
            from = rule.from;
        }

        if (rule.service != "") {
            to = _("Service %s").printf (rule.service);
        } else if (rule.to_ports != "") {
            if (rule.to_ports.contains (":") || rule.to_ports.contains (",")) {
                to = _("%s Ports %s").printf (rule.to, rule.to_ports.replace (":", "-"));
            } else {
                to = _("%s Port %s").printf (rule.to, rule.to_ports.replace (":", "-"));
            }
        } else {
            to = rule.to;
        }

        Gtk.TreeIter iter;
        list_store.append (out iter);
        list_store.set (iter, Columns.ACTION, action, Columns.PROTOCOL, protocol,
                Columns.DIRECTION, direction, Columns.V6, version, Columns.ENABLED, enabled,
                Columns.RULE, rule, Columns.TO, to.strip (), Columns.FROM, from.strip (),
                Columns.ZONE, rule.direction == OUT ? _("Outgoing") : (rule.zone != "" ? rule.zone : FirewallHelpers.get_default_zone ()),
                Columns.PRIORITY, rule.service != "" ? "" : rule.priority.to_string ());
    }

    private void create_treeview () {
        list_store = new Gtk.ListStore (Columns.N_COLUMNS, typeof (string),
                                                           typeof (string),
                                                           typeof (string),
                                                           typeof (string),
                                                           typeof (string),
                                                           typeof (string),
                                                           typeof (bool),
                                                           typeof (FirewallHelpers.Rule),
                                                           typeof (string),
                                                           typeof (string));

        // The View:
        view = new Gtk.TreeView.with_model (list_store) {
            activate_on_single_click = true,
            hexpand = true,
            vexpand = true
        };

        var celltoggle = new Gtk.CellRendererToggle ();
        var cell = new Gtk.CellRendererText ();
        view.insert_column_with_attributes (-1, _("Enabled"), celltoggle, "active", Columns.ENABLED);
        view.insert_column_with_attributes (-1, _("Version"), cell, "text", Columns.V6);
        view.insert_column_with_attributes (-1, _("Action"), cell, "text", Columns.ACTION);
        view.insert_column_with_attributes (-1, _("Protocol"), cell, "text", Columns.PROTOCOL);
        view.insert_column_with_attributes (-1, _("Direction"), cell, "text", Columns.DIRECTION);
        view.insert_column_with_attributes (-1, _("To"), cell, "text", Columns.TO);
        view.insert_column_with_attributes (-1, _("From"), cell, "text", Columns.FROM);
        view.insert_column_with_attributes (-1, _("Zone"), cell, "text", Columns.ZONE);
        view.insert_column_with_attributes (-1, _("Priority"), cell, "text", Columns.PRIORITY);

        celltoggle.toggled.connect ((path) => {
            Value active;
            Gtk.TreeIter iter;
            list_store.get_iter (out iter, new Gtk.TreePath.from_string (path));
            list_store.get_value (iter, Columns.ENABLED, out active);
            var is_active = !active.get_boolean ();
            list_store.set (iter, Columns.ENABLED, is_active);

            Value rule_value;
            list_store.get_value (iter, Columns.RULE, out rule_value);
            FirewallHelpers.Rule rule = (FirewallHelpers.Rule)rule_value.get_object ();
            string gen_hash = generate_hash_for_rule (rule);
            if (is_active == false) {
                disable_rule (rule);
            } else {
                enable_rule (gen_hash);
            }

        });

        var add_button = new Gtk.Button.from_icon_name ("list-add-symbolic");

        remove_button = new Gtk.Button.from_icon_name ("list-remove-symbolic") {
            sensitive = false
        };

        var actionbar = new Gtk.ActionBar ();
        actionbar.add_css_class (Granite.STYLE_CLASS_FLAT);
        actionbar.pack_start (add_button);
        actionbar.pack_start (remove_button);

        var scrolled = new Gtk.ScrolledWindow () {
            child = view
        };

        var view_box = new Gtk.Box (VERTICAL, 0);
        view_box.append (scrolled);
        view_box.append (actionbar);

        frame = new Gtk.Frame (null) {
            child = view_box,
            sensitive = false
        };

        var start_button_label = new Gtk.Label (_("The firewall service isn't running"));

        stopped_infobar = new Gtk.InfoBar () {
            message_type = WARNING,
            revealed = false
        };
        stopped_infobar.add_button (_("Start"), 0);
        stopped_infobar.add_child (start_button_label);
        stopped_infobar.response.connect (() => {
            status_switch.active = true;
        });

        error_label = new Gtk.Label ("") {
            wrap = true,
            xalign = 0
        };

        error_infobar = new Gtk.InfoBar () {
            message_type = ERROR,
            revealed = false,
            show_close_button = true
        };
        error_infobar.add_child (error_label);
        error_infobar.response.connect (() => {
            error_infobar.revealed = false;
        });

        var page_box = new Gtk.Box (VERTICAL, 12);
        page_box.append (error_infobar);
        page_box.append (stopped_infobar);
        page_box.append (frame);

        child = page_box;
        show_end_title_buttons = true;

        view.cursor_changed.connect (() => {
            remove_button.sensitive = true;
        });

        add_button.clicked.connect (() => {
            var policy_combobox = new Gtk.ComboBoxText ();
            policy_combobox.append_text (_("Allow"));
            policy_combobox.append_text (_("Deny"));
            policy_combobox.append_text (_("Reject"));
            policy_combobox.active = 0;

            var policy_label = new Gtk.Label (_("Action:")) {
                mnemonic_widget = policy_combobox,
                xalign = 1
            };

            var protocol_combobox = new Gtk.ComboBoxText ();
            protocol_combobox.append_text ("TCP");
            protocol_combobox.append_text ("UDP");
            protocol_combobox.active = 0;

            var protocol_label = new Gtk.Label (_("Protocol:")) {
                mnemonic_widget = protocol_combobox,
                xalign = 1
            };

            var version_combobox = new Gtk.ComboBoxText ();
            version_combobox.append_text ("IPv4");
            version_combobox.append_text ("IPv6");
            version_combobox.append_text (_("Both"));
            version_combobox.active = 0;

            var version_label = new Gtk.Label (_("Version:")) {
                mnemonic_widget = version_combobox,
                xalign = 1
            };

            var direction_combobox = new Gtk.ComboBoxText ();
            direction_combobox.append_text (_("In"));
            direction_combobox.append_text (_("Out"));
            direction_combobox.active = 0;

            var direction_label = new Gtk.Label (_("Direction:")) {
                mnemonic_widget = direction_combobox,
                xalign = 1
            };

            var service_combobox = new Gtk.ComboBoxText ();
            service_combobox.append_text (_("Custom port"));
            foreach (var service_name in FirewallHelpers.get_services ()) {
                service_combobox.append_text (service_name);
            }
            service_combobox.active = 0;

            var service_label = new Gtk.Label (_("Service:")) {
                mnemonic_widget = service_combobox,
                xalign = 1
            };

            var zone_combobox = new Gtk.ComboBoxText ();
            var default_zone = FirewallHelpers.get_default_zone ();
            var zone_index = 0;
            foreach (var zone_name in FirewallHelpers.get_zones ()) {
                if (zone_name == default_zone) {
                    zone_index = zone_combobox.model.iter_n_children (null);
                }
                zone_combobox.append_text (zone_name);
            }
            zone_combobox.active = zone_index;

            var zone_label = new Gtk.Label (_("Zone:")) {
                mnemonic_widget = zone_combobox,
                xalign = 1
            };

            // Advanced: firewalld evaluates lower priorities first, so deny rules default to -10
            var priority_spin = new Gtk.SpinButton.with_range (-32768, 32767, 1) {
                value = 0
            };

            var priority_label = new Gtk.Label (_("Priority:")) {
                mnemonic_widget = priority_spin,
                tooltip_text = _("Rules with a lower number are evaluated first"),
                xalign = 1
            };

            var advanced_grid = new Gtk.Grid () {
                column_spacing = 12,
                row_spacing = 6
            };
            advanced_grid.attach (priority_label, 0, 0);
            advanced_grid.attach (priority_spin, 1, 0);

            var advanced_expander = new Gtk.Expander (_("Advanced")) {
                child = advanced_grid
            };

            policy_combobox.changed.connect (() => {
                priority_spin.value = policy_combobox.active == 0 ? 0 : FirewallHelpers.DENY_PRIORITY;
            });

            var ports_entry = new Gtk.Entry () {
                input_purpose = NUMBER,
                placeholder_text = _("%d or %d-%d").printf (80, 80, 85)
            };

            var ports_label = new Gtk.Label (_("Ports:")) {
                mnemonic_widget = ports_entry,
                xalign = 1
            };

            var do_add_button = new Gtk.Button.with_label (_("Add Rule")) {
                halign = END,
                hexpand = true,
                margin_top = 6
            };
            do_add_button.add_css_class (Granite.STYLE_CLASS_SUGGESTED_ACTION);

            var popover_grid = new Gtk.Grid () {
                margin_top = 12,
                margin_end = 12,
                margin_start = 12,
                margin_bottom = 12,
                column_spacing = 12,
                row_spacing = 6
            };
            popover_grid.attach (policy_label, 0, 0);
            popover_grid.attach (policy_combobox, 1, 0);
            popover_grid.attach (protocol_label, 0, 1);
            popover_grid.attach (protocol_combobox, 1, 1);
            popover_grid.attach (version_label, 0, 2);
            popover_grid.attach (version_combobox, 1, 2);
            popover_grid.attach (direction_label, 0, 3);
            popover_grid.attach (direction_combobox, 1, 3);
            popover_grid.attach (ports_label, 0, 4);
            popover_grid.attach (ports_entry, 1, 4);
            popover_grid.attach (service_label, 0, 5);
            popover_grid.attach (service_combobox, 1, 5);
            popover_grid.attach (zone_label, 0, 6);
            popover_grid.attach (zone_combobox, 1, 6);
            popover_grid.attach (advanced_expander, 0, 7, 2);
            popover_grid.attach (do_add_button, 0, 8, 2);

            // A predefined service always allows incoming traffic on its own ports
            service_combobox.changed.connect (() => {
                var is_service = service_combobox.active > 0;
                ports_entry.sensitive = !is_service;
                protocol_combobox.sensitive = !is_service;
                version_combobox.sensitive = !is_service;
                direction_combobox.sensitive = !is_service;
                policy_combobox.sensitive = !is_service;
                advanced_expander.sensitive = !is_service;
                if (is_service) {
                    policy_combobox.active = 0;
                    direction_combobox.active = 0;
                }
            });

            var add_popover = new Gtk.Popover () {
                child = popover_grid
            };
            add_popover.set_parent (add_button);
            add_popover.popup ();

            do_add_button.clicked.connect (() => {
                var rule = new FirewallHelpers.Rule ();

                if (direction_combobox.active == 0) {
                    rule.direction = IN;
                } else {
                    rule.direction = OUT;
                }

                if (protocol_combobox.active == 0) {
                    rule.protocol = TCP;
                } else {
                    rule.protocol = UDP;
                }

                switch (policy_combobox.active) {
                    case 0:
                        rule.action = ALLOW;
                        break;
                    case 1:
                        rule.action = DENY;
                        break;
                    case 2:
                        rule.action = REJECT;
                        break;
                }

                switch (version_combobox.active) {
                    case 0:
                        rule.version = IPV4;
                        break;
                    case 1:
                        rule.version = IPV6;
                        break;
                    case 2:
                        rule.version = BOTH;
                        break;
                }

                rule.zone = zone_combobox.get_active_text () ?? "";
                if (service_combobox.active > 0) {
                    rule.service = service_combobox.get_active_text ();
                } else {
                    rule.to_ports = ports_entry.text.strip ();
                    rule.priority = (int) priority_spin.value;
                }

                FirewallHelpers.add_rule (rule);
                report_helper_errors ();
                add_popover.popdown ();
                show_rules ();
            });
        });

        remove_button.clicked.connect (() => {
            Gtk.TreePath path;
            Gtk.TreeViewColumn column;
            view.get_cursor (out path, out column);
            Gtk.TreeIter iter;
            list_store.get_iter (out iter, path);
            Value val;
            list_store.get_value (iter, Columns.RULE, out val);
            var rule = (FirewallHelpers.Rule) val.get_object ();
            string gen_hash = generate_hash_for_rule (rule);
            Value active;
            list_store.get_value (iter, Columns.ENABLED, out active);
            if (active.get_boolean ()) {
                FirewallHelpers.remove_rule (rule);
                report_helper_errors ();
            } else {
                delete_disabled_rule (gen_hash);
            }
            show_rules ();
        });
    }

    private void update_status () {
        frame.sensitive = status_switch.active;
        stopped_infobar.revealed = unlocked && !status_switch.active;

        if (status_switch.active) {
            status_type = SUCCESS;
            status = _("Enabled");
            show_rules ();
        } else {
            status_type = OFFLINE;
            status = _("Disabled");
        }
    }
}
