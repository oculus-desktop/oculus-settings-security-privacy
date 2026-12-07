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
    private const string TAILNET_RANGE = "100.64.0.0/10";

    private Adw.Banner error_banner;
    private Adw.Banner stopped_banner;
    private Gtk.Box content;
    private Gtk.Button unlock_button;
    private bool loading = false;
    private bool unlocked = false;
    private Settings settings;
    private Gee.HashMap<string, FirewallHelpers.Rule> disabled_rules;
    private Polkit.Permission? permission;

    private Adw.PreferencesGroup overview_group;
    private Adw.ComboRow zone_row;
    private Adw.SwitchRow panic_row;
    private Adw.SwitchRow log_row;
    private Adw.PreferencesGroup tailscale_group;
    private Adw.SwitchRow tailnet_row;
    private Adw.PreferencesGroup networks_group;
    private Adw.PreferencesGroup services_group;
    private Adw.PreferencesGroup rules_group;
    private Adw.PreferencesGroup policies_group;
    private Adw.SwitchRow forward_row;
    private Gtk.Widget[] dynamic_rows = {};
    private Gtk.Widget[] network_rows = {};
    private Gtk.Widget[] service_rows = {};
    private Gtk.Widget[] rule_rows = {};
    private Gtk.Widget[] policy_rows = {};
    private string[] zone_names = {};
    private string[] zone_titles = {};
    private string default_zone_name = "";
    private bool refreshing = false;
    private bool refresh_again = false;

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

        build_ui ();

        unlock_button = add_button (_("Unlock"));
        unlock_button.clicked.connect (on_unlock_button_clicked);
    }

    private void build_ui () {
        error_banner = new Adw.Banner ("") {
            button_label = _("Dismiss"),
            revealed = false
        };
        error_banner.button_clicked.connect (() => error_banner.revealed = false);

        stopped_banner = new Adw.Banner (_("The firewall service isn't running")) {
            button_label = _("Start"),
            revealed = false
        };
        stopped_banner.button_clicked.connect (() => status_switch.active = true);

        // Overview: how the whole firewall behaves
        zone_row = new Adw.ComboRow () {
            title = _("Default Protection"),
            subtitle = _("How strictly networks without their own setting are protected")
        };
        zone_row.notify["selected"].connect (() => {
            if (loading || zone_row.selected >= zone_names.length) {
                return;
            }
            FirewallHelpers.set_default_zone (zone_names[zone_row.selected]);
            report_helper_errors ();
            refresh_sections ();
        });

        panic_row = new Adw.SwitchRow () {
            title = _("Block All Traffic"),
            subtitle = _("Cut every connection in and out, for example when you suspect an attack. Turn it off to return to normal.")
        };
        panic_row.notify["active"].connect (() => {
            if (!loading) {
                FirewallHelpers.set_panic_mode (panic_row.active);
                report_helper_errors ();
            }
        });

        log_row = new Adw.SwitchRow () {
            title = _("Log Blocked Connections"),
            subtitle = _("Record refused connections in the system log")
        };
        log_row.notify["active"].connect (() => {
            if (!loading) {
                FirewallHelpers.set_log_denied (log_row.active);
                report_helper_errors ();
            }
        });

        overview_group = new Adw.PreferencesGroup ();
        overview_group.add (zone_row);
        overview_group.add (panic_row);
        overview_group.add (log_row);

        // Tailscale: its own zone, so the tailnet can be trusted without opening anything to the local network
        tailnet_row = new Adw.SwitchRow () {
            title = _("Allow Connections From Your Tailnet"),
            subtitle = _("Devices signed in to your Tailscale network can reach this computer. Tailscale already limits who they are.")
        };
        tailnet_row.notify["active"].connect (() => {
            if (!loading) {
                FirewallHelpers.set_zone_target (FirewallHelpers.TAILSCALE_ZONE, tailnet_row.active ? "ACCEPT" : "default");
                report_helper_errors ();
                refresh_sections ();
            }
        });

        tailscale_group = new Adw.PreferencesGroup () {
            title = _("Tailscale"),
            visible = false
        };
        tailscale_group.add (tailnet_row);

        networks_group = new Adw.PreferencesGroup () {
            title = _("Networks"),
            description = _("Choose how much each connection is trusted. A home network can allow more than a café.")
        };

        services_group = new Adw.PreferencesGroup () {
            title = _("Allowed Services"),
            description = _("Apps and features other devices may connect to on this computer")
        };

        rules_group = new Adw.PreferencesGroup () {
            title = _("Custom Rules"),
            description = _("Allow or block specific ports, incoming or outgoing")
        };

        forward_row = new Adw.SwitchRow () {
            title = _("Share This Computer's Connection With Your Tailnet"),
            subtitle = _("Lets devices on your tailnet use this computer as an exit node or to reach this network.")
        };
        forward_row.notify["active"].connect (() => {
            if (!loading) {
                FirewallHelpers.set_tailnet_forwarding (forward_row.active);
                report_helper_errors ();
                refresh_sections ();
            }
        });

        policies_group = new Adw.PreferencesGroup () {
            title = _("Traffic Between Networks"),
            description = _("Policies that decide what may pass from one network to another through this computer")
        };
        policies_group.add (forward_row);

        var add_rule_button = new Gtk.Button.with_label (_("Add Rule…")) {
            valign = CENTER
        };
        add_rule_button.clicked.connect (show_add_rule_dialog);
        rules_group.header_suffix = add_rule_button;

        content = new Gtk.Box (VERTICAL, 24) {
            margin_top = 12,
            margin_bottom = 12,
            margin_start = 12,
            margin_end = 12,
            sensitive = false
        };
        content.append (overview_group);
        content.append (tailscale_group);
        content.append (networks_group);
        content.append (services_group);
        content.append (rules_group);
        content.append (policies_group);

        var page_box = new Gtk.Box (VERTICAL, 0);
        page_box.append (error_banner);
        page_box.append (stopped_banner);
        page_box.append (new Gtk.ScrolledWindow () {
            child = new Adw.Clamp () {
                child = content,
                maximum_size = 720
            },
            vexpand = true
        });

        child = page_box;
        show_end_title_buttons = true;
    }

    private async void on_unlock_button_clicked () {
        var has_permission = yield get_permission ();
        if (!has_permission) {
            return;
        }

        unlock_button.sensitive = false;
        unlocked = true;
        var running = FirewallHelpers.get_status ();
        loading = true;
        status_switch.active = running; // Updates the page when it changes
        loading = false;
        status_switch.sensitive = true;
        if (!running) {
            update_status ();
        }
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
        error_banner.title = message;
        error_banner.revealed = true;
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

    /* Reads firewalld again and rebuilds every section, so the page always shows what is really configured. */
    private void refresh_sections () {
        reload_sections.begin ();
    }

    private async void reload_sections () {
        if (refreshing) {
            refresh_again = true;
            return;
        }
        refreshing = true;

        do {
            refresh_again = false;
            content.sensitive = false;
            status_switch.sensitive = false;
            yield FirewallHelpers.load ();
            build_sections ();
            FirewallHelpers.done_loading ();
            status_switch.sensitive = true;
            content.sensitive = status_switch.active;
        } while (refresh_again);

        refreshing = false;
    }

    private void build_sections () {
        loading = true;

        // Default protection
        var default_zone = FirewallHelpers.get_default_zone ();
        default_zone_name = default_zone;
        zone_names = FirewallHelpers.get_zones ();
        zone_titles = {};
        var zone_model = new Gtk.StringList (null);
        uint selected = 0;
        for (uint i = 0; i < zone_names.length; i++) {
            var short_name = FirewallHelpers.get_zone_text (zone_names[i], "short");
            zone_titles += short_name != "" ? short_name : zone_names[i];
            zone_model.append (zone_titles[i]);
            if (zone_names[i] == default_zone) {
                selected = i;
            }
        }
        zone_row.model = zone_model;
        zone_row.selected = selected;

        var description = FirewallHelpers.get_zone_text (default_zone, "description");
        zone_row.subtitle = description != "" ? description : _("How strictly networks without their own setting are protected");

        panic_row.active = FirewallHelpers.get_panic_mode ();
        log_row.active = FirewallHelpers.get_log_denied ();

        // Tailscale
        var has_tailscale = FirewallHelpers.zone_exists (FirewallHelpers.TAILSCALE_ZONE);
        tailscale_group.visible = has_tailscale;
        if (has_tailscale) {
            tailnet_row.active = FirewallHelpers.get_zone_text (FirewallHelpers.TAILSCALE_ZONE, "target") == "ACCEPT";
        }

        // Networks → zones
        foreach (var row in network_rows) {
            networks_group.remove (row);
        }
        network_rows = {};

        foreach (var info in FirewallHelpers.get_active_zone_infos ()) {
            foreach (var interface_name in info.interfaces) {
                if (interface_name == FirewallHelpers.TAILSCALE_INTERFACE) {
                    continue; // Controlled by the Tailscale switch above
                }
                add_network_row (interface_name, info.name);
            }
        }
        networks_group.visible = network_rows.length > 0;

        // Services allowed in the default zone
        foreach (var row in service_rows) {
            services_group.remove (row);
        }
        service_rows = {};

        foreach (var service in FirewallHelpers.get_zone_services (default_zone)) {
            add_service_row (default_zone, service);
        }
        add_service_picker (default_zone);

        // Rules
        foreach (var row in rule_rows) {
            rules_group.remove (row);
        }
        rule_rows = {};

        foreach (var rule in FirewallHelpers.get_rules ()) {
            // Plain services are listed above, not as rules
            if (rule.service == "") {
                add_rule_row (rule, true, "");
            }
        }

        load_disabled_rules ();
        foreach (var entry in disabled_rules.entries) {
            add_rule_row (entry.value, false, entry.key);
        }

        // Policies
        foreach (var row in policy_rows) {
            policies_group.remove (row);
        }
        policy_rows = {};

        forward_row.visible = has_tailscale;
        forward_row.active = has_tailscale && FirewallHelpers.policy_exists (FirewallHelpers.TAILNET_FORWARD_POLICY);

        foreach (var policy in FirewallHelpers.get_policies ()) {
            if (policy.name == FirewallHelpers.TAILNET_FORWARD_POLICY) {
                continue; // Shown as the switch above
            }

            var row = new Adw.ActionRow () {
                title = policy.name,
                subtitle = _("%s → %s · %s").printf (
                    string.joinv (", ", policy.ingress), string.joinv (", ", policy.egress), policy.target
                ),
                tooltip_text = policy.description
            };
            policies_group.add (row);
            policy_rows += row;
        }
        policies_group.visible = forward_row.visible || policy_rows.length > 0;

        loading = false;
    }

    private void add_network_row (string interface_name, string zone) {
        var row = new Adw.ComboRow () {
            title = interface_name,
            model = new Gtk.StringList (null)
        };

        var model = (Gtk.StringList) row.model;
        uint selected = 0;
        for (uint i = 0; i < zone_names.length; i++) {
            model.append (zone_titles[i]);
            if (zone_names[i] == zone) {
                selected = i;
            }
        }
        row.selected = selected;
        row.subtitle = FirewallHelpers.get_zone_text (zone, "description");

        row.notify["selected"].connect (() => {
            if (loading || row.selected >= zone_names.length) {
                return;
            }
            FirewallHelpers.set_interface_zone (interface_name, zone_names[row.selected]);
            report_helper_errors ();
            refresh_sections ();
        });

        networks_group.add (row);
        network_rows += row;
    }

    private void add_service_row (string zone, string service) {
        var text = FirewallHelpers.get_service_text (service);
        var row = new Adw.ActionRow () {
            title = Markup.escape_text (text.title),
            subtitle = Markup.escape_text (text.description)
        };

        var remove = new Gtk.Button.from_icon_name ("user-trash-symbolic") {
            valign = CENTER,
            tooltip_text = _("Stop Allowing"),
            has_frame = false
        };
        remove.clicked.connect (() => {
            FirewallHelpers.set_zone_service (zone, service, false);
            report_helper_errors ();
            refresh_sections ();
        });
        row.add_suffix (remove);

        services_group.add (row);
        service_rows += row;
    }

    /* One row to open another service: firewalld ships a catalog (ssh, samba, kdeconnect, ...) so users never need to
     * know port numbers. */
    private void add_service_picker (string zone) {
        var enabled = new Gee.HashSet<string> ();
        foreach (var service in FirewallHelpers.get_zone_services (zone)) {
            enabled.add (service);
        }

        var names = new Gee.ArrayList<string> ();
        var labels = new Gtk.StringList (null);
        labels.append (_("Choose a service…"));
        foreach (var service in FirewallHelpers.get_services ()) {
            if (!(service in enabled)) {
                labels.append (FirewallHelpers.get_service_text (service).title);
                names.add (service);
            }
        }

        var picker = new Adw.ComboRow () {
            title = _("Allow Another Service"),
            model = labels
        };
        picker.notify["selected"].connect (() => {
            if (loading || picker.selected == 0 || picker.selected > names.size) {
                return;
            }
            FirewallHelpers.set_zone_service (zone, names[(int) picker.selected - 1], true);
            report_helper_errors ();
            refresh_sections ();
        });

        services_group.add (picker);
        service_rows += picker;
    }

    private string describe_rule (FirewallHelpers.Rule rule) {
        string verb;
        switch (rule.action) {
            case ALLOW:
                verb = _("Allow");
                break;
            case DENY:
                verb = _("Block");
                break;
            default:
                verb = _("Reject");
                break;
        }

        string protocol;
        switch (rule.protocol) {
            case UDP:
                protocol = "UDP";
                break;
            case TCP:
                protocol = "TCP";
                break;
            default:
                protocol = "TCP/UDP";
                break;
        }

        var ports = rule.to_ports.replace (":", "–");
        string what;
        if (ports == "") {
            what = protocol;
        } else if (ports.contains ("–") || ports.contains (",")) {
            what = _("%s ports %s").printf (protocol, ports);
        } else {
            what = _("%s port %s").printf (protocol, ports);
        }

        var direction = rule.direction == OUT ? _("outgoing") : _("incoming");
        string who = "";
        if (rule.from == TAILNET_RANGE) {
            who = _(" from your tailnet");
        } else if (rule.from != "") {
            who = _(" from %s").printf (rule.from);
        }

        return _("%s %s %s%s").printf (verb, direction, what, who);
    }

    private void add_rule_row (FirewallHelpers.Rule rule, bool enabled, string hash) {
        var details = new Gee.ArrayList<string> ();
        if (rule.direction != OUT) {
            details.add (rule.zone != "" ? rule.zone : FirewallHelpers.get_default_zone ());
        }
        if (rule.version == IPV4) {
            details.add ("IPv4");
        } else if (rule.version == IPV6) {
            details.add ("IPv6");
        }
        if (rule.priority != 0) {
            details.add (_("Priority %d").printf (rule.priority));
        }
        if (rule.expires > 0) {
            var until = new DateTime.from_unix_local (rule.expires);
            details.add (_("Until %s").printf (until.format (Granite.DateTime.get_default_time_format (false))));
        }

        var row = new Adw.ActionRow () {
            title = describe_rule (rule),
            subtitle = string.joinv (" · ", details.to_array ())
        };

        var toggle = new Gtk.Switch () {
            valign = CENTER,
            active = enabled,
            tooltip_text = _("Turn this rule on or off")
        };
        toggle.notify["active"].connect (() => {
            if (loading) {
                return;
            }
            if (toggle.active) {
                enable_rule (generate_hash_for_rule (rule));
            } else {
                disable_rule (rule);
            }
            refresh_sections ();
        });
        // A temporary rule ends by itself; turning it off would turn it into a saved, disabled rule
        if (rule.expires == 0) {
            row.add_suffix (toggle);
            row.activatable_widget = toggle;
        }

        var remove = new Gtk.Button.from_icon_name ("user-trash-symbolic") {
            valign = CENTER,
            tooltip_text = _("Delete Rule"),
            has_frame = false
        };
        remove.clicked.connect (() => {
            if (toggle.active) {
                FirewallHelpers.remove_rule (rule);
                report_helper_errors ();
            } else {
                delete_disabled_rule (generate_hash_for_rule (rule));
            }
            refresh_sections ();
        });
        row.add_suffix (remove);

        rules_group.add (row);
        rule_rows += row;
    }

    private void show_add_rule_dialog () {
        var action_row = new Adw.ComboRow () {
            title = _("Action"),
            model = new Gtk.StringList ({ _("Allow"), _("Block"), _("Reject") })
        };

        var direction_row = new Adw.ComboRow () {
            title = _("Direction"),
            model = new Gtk.StringList ({ _("Incoming"), _("Outgoing") })
        };

        var service_names = new Gee.ArrayList<string> ();
        var service_labels = new Gtk.StringList ({ _("A specific port") });
        foreach (var service in FirewallHelpers.get_services ()) {
            service_labels.append (FirewallHelpers.get_service_text (service).title);
            service_names.add (service);
        }
        var service_row = new Adw.ComboRow () {
            title = _("Applies To"),
            model = service_labels
        };

        var ports_row = new Adw.EntryRow () {
            title = _("Ports (for example 8080 or 8000-8100)"),
            input_purpose = Gtk.InputPurpose.FREE_FORM
        };

        var protocol_row = new Adw.ComboRow () {
            title = _("Protocol"),
            model = new Gtk.StringList ({ "TCP", "UDP" })
        };

        var from_row = new Adw.ComboRow () {
            title = _("From"),
            model = new Gtk.StringList ({ _("Anywhere"), _("Your tailnet"), _("A specific address") })
        };

        var address_row = new Adw.EntryRow () {
            title = _("Address or network (for example 192.168.1.0/24)"),
            visible = false
        };

        var duration_row = new Adw.ComboRow () {
            title = _("Keep Open"),
            subtitle = _("A timed rule is removed by itself and is never saved"),
            model = new Gtk.StringList ({ _("Until I remove it"), _("For 1 hour"), _("For 1 day") })
        };

        var version_row = new Adw.ComboRow () {
            title = _("IP Version"),
            model = new Gtk.StringList ({ "IPv4", "IPv6", _("Both") })
        };

        var zone_labels = new Gtk.StringList (null);
        foreach (unowned var title in zone_titles) {
            zone_labels.append (title);
        }
        var zone_row_dialog = new Adw.ComboRow () {
            title = _("Network"),
            subtitle = _("Which kind of network the rule applies to"),
            model = zone_labels
        };
        for (uint i = 0; i < zone_names.length; i++) {
            if (zone_names[i] == default_zone_name) {
                zone_row_dialog.selected = i;
            }
        }

        // firewalld evaluates lower priorities first, so block rules default to -10 to win over a plain allow
        var priority_row = new Adw.SpinRow.with_range (-32768, 32767, 1) {
            title = _("Priority"),
            subtitle = _("Rules with a lower number are checked first"),
            value = 0
        };

        var advanced = new Adw.ExpanderRow () {
            title = _("Advanced")
        };
        advanced.add_row (version_row);
        advanced.add_row (zone_row_dialog);
        advanced.add_row (priority_row);

        var group = new Adw.PreferencesGroup ();
        group.add (action_row);
        group.add (direction_row);
        group.add (service_row);
        group.add (ports_row);
        group.add (protocol_row);
        group.add (from_row);
        group.add (address_row);
        group.add (duration_row);
        group.add (advanced);

        action_row.notify["selected"].connect (() => {
            priority_row.value = action_row.selected == 0 ? 0 : FirewallHelpers.DENY_PRIORITY;
        });
        from_row.notify["selected"].connect (() => {
            address_row.visible = from_row.selected == 2;
        });
        // A predefined service only ever allows incoming traffic on its own ports
        service_row.notify["selected"].connect (() => {
            var is_service = service_row.selected > 0;
            ports_row.visible = !is_service;
            protocol_row.visible = !is_service;
            from_row.sensitive = !is_service;
            direction_row.sensitive = !is_service;
            action_row.sensitive = !is_service;
            if (is_service) {
                action_row.selected = 0;
                direction_row.selected = 0;
                from_row.selected = 0;
            }
        });

        var add_button = new Gtk.Button.with_label (_("Add Rule"));
        add_button.add_css_class (Granite.STYLE_CLASS_SUGGESTED_ACTION);

        var cancel_button = new Gtk.Button.with_label (_("Cancel"));

        var header = new Adw.HeaderBar () {
            show_end_title_buttons = false,
            show_start_title_buttons = false
        };
        header.pack_start (cancel_button);
        header.pack_end (add_button);

        var toolbar = new Adw.ToolbarView () {
            content = new Gtk.ScrolledWindow () {
                child = new Gtk.Box (VERTICAL, 0) {
                    margin_top = 12,
                    margin_bottom = 12,
                    margin_start = 12,
                    margin_end = 12
                },
                propagate_natural_height = true
            }
        };
        ((Gtk.Box) ((Gtk.ScrolledWindow) toolbar.content).child).append (group);
        toolbar.add_top_bar (header);

        var dialog = new Adw.Dialog () {
            title = _("Add Rule"),
            child = toolbar,
            content_width = 480
        };

        cancel_button.clicked.connect (() => dialog.close ());
        add_button.clicked.connect (() => {
            var rule = new FirewallHelpers.Rule ();
            rule.direction = direction_row.selected == 0 ? FirewallHelpers.Rule.Direction.IN : FirewallHelpers.Rule.Direction.OUT;
            rule.action = (FirewallHelpers.Rule.Action) action_row.selected;
            rule.zone = zone_names[zone_row_dialog.selected];
            rule.timeout = duration_row.selected == 1 ? 3600 : duration_row.selected == 2 ? 86400 : 0;

            if (service_row.selected > 0) {
                rule.service = service_names[(int) service_row.selected - 1];
            } else {
                var ports = ports_row.text.strip ().replace ("-", ":");
                if (ports == "") {
                    ports_row.add_css_class (Granite.STYLE_CLASS_ERROR);
                    return;
                }

                rule.to_ports = ports;
                rule.protocol = protocol_row.selected == 0 ? FirewallHelpers.Rule.Protocol.TCP : FirewallHelpers.Rule.Protocol.UDP;
                rule.priority = (int) priority_row.value;
                rule.version = (FirewallHelpers.Rule.Version) version_row.selected;

                if (from_row.selected == 1) {
                    rule.from = TAILNET_RANGE;
                    rule.version = FirewallHelpers.Rule.Version.IPV4;
                } else if (from_row.selected == 2) {
                    rule.from = address_row.text.strip ();
                }
            }

            FirewallHelpers.add_rule (rule);
            report_helper_errors ();
            dialog.close ();
            refresh_sections ();
        });

        dialog.present (this);
    }

    private void update_status () {
        content.sensitive = status_switch.active;
        stopped_banner.revealed = unlocked && !status_switch.active;

        if (status_switch.active) {
            status_type = SUCCESS;
            status = _("Enabled");
            refresh_sections ();
        } else {
            status_type = OFFLINE;
            status = _("Disabled");
        }
    }
}
