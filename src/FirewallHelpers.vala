// -*- Mode: vala; indent-tabs-mode: nil; tab-width: 4 -*-
/*-
 * Copyright (c) 2014 elementary LLC. (http://launchpad.net/switchboard-plug-security-privacy)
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

namespace SecurityPrivacy.FirewallHelpers {
    private const string FIREWALLD_NAME = "org.fedoraproject.FirewallD1";
    private const string FIREWALLD_PATH = "/org/fedoraproject/FirewallD1";
    private const string FIREWALLD_CONFIG_PATH = "/org/fedoraproject/FirewallD1/config";
    private const string FIREWALLD_UNIT = "firewalld.service";
    private const string EGRESS_POLICY = "oculus-egress";

    // Rules that must win over a plain allow rule in the same zone/policy
    public const int DENY_PRIORITY = -10;

    private DBusConnection? system_bus = null;

    // Answers read ahead by load (), so the page can be built without waiting on firewalld
    private HashTable<string, Variant>? cache = null;

    // Message of the most recent failed D-Bus call; the panel shows it and clears it
    public string? last_error = null;

    private DBusConnection? get_bus () {
        if (system_bus == null) {
            try {
                system_bus = Bus.get_sync (BusType.SYSTEM);
            } catch (Error e) {
                warning ("Unable to connect to the system bus: %s", e.message);
            }
        }

        return system_bus;
    }

    // Synchronous call; polkit authorization is requested interactively by firewalld/systemd
    private Variant? call (string name, string path, string iface, string method, Variant? parameters, bool autostart = true) {
        var bus = get_bus ();
        if (bus == null) {
            return null;
        }

        string? key = null;
        if (cache != null) {
            key = "%s %s.%s %s".printf (path, iface, method, parameters != null ? parameters.print (false) : "");
            var cached = cache[key];
            if (cached != null) {
                return cached;
            }
        }

        try {
            var result = bus.call_sync (
                name, path, iface, method, parameters, null,
                DBusCallFlags.ALLOW_INTERACTIVE_AUTHORIZATION | (autostart ? DBusCallFlags.NONE : DBusCallFlags.NO_AUTO_START),
                -1, null
            );
            if (key != null) {
                cache[key] = result;
            }
            return result;
        } catch (Error e) {
            warning ("%s.%s failed: %s", iface, method, e.message);
            GLib.DBusError.strip_remote_error (e);
            last_error = e.message;
            return null;
        }
    }

    private Variant? firewalld (string iface_suffix, string method, Variant? parameters, string path = FIREWALLD_PATH) {
        var iface = iface_suffix == "" ? FIREWALLD_NAME : "%s.%s".printf (FIREWALLD_NAME, iface_suffix);
        return call (FIREWALLD_NAME, path, iface, method, parameters);
    }

    /* firewalld answers each call slowly (it checks polkit every time), so everything the page shows is read on a
     * worker thread. Until done_loading () the getters below return those answers; nothing may be changed meanwhile. */
    public async void load () {
        cache = new HashTable<string, Variant> (str_hash, str_equal);
        SourceFunc resume = load.callback;
        var thread = new Thread<void> ("firewall", () => {
            read_everything ();
            Idle.add ((owned) resume);
        });
        yield;
        thread.join ();
    }

    public void done_loading () {
        cache = null;
    }

    private void read_everything () {
        var default_zone = get_default_zone ();
        foreach (unowned var zone in get_zones ()) {
            get_zone_settings (zone);
        }
        get_panic_mode ();
        get_log_denied ();
        get_active_zone_infos ();
        get_zone_services (default_zone);
        get_services ();
        get_rules ();
        get_policies ();
        policy_exists (TAILNET_FORWARD_POLICY);
    }

    /* --- Service state (firewalld.service via systemd) --- */

    public bool get_status () {
        var owner = call (
            "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
            "NameHasOwner", new Variant ("(s)", FIREWALLD_NAME), false
        );
        if (owner == null || !owner.get_child_value (0).get_boolean ()) {
            return false;
        }

        var state = call (
            FIREWALLD_NAME, FIREWALLD_PATH, "org.freedesktop.DBus.Properties", "Get",
            new Variant ("(ss)", FIREWALLD_NAME, "state"), false
        );
        if (state == null) {
            return false;
        }

        Variant inner;
        state.get ("(v)", out inner);
        return inner.get_string () == "RUNNING";
    }

    public void set_status (bool status) {
        const string SYSTEMD = "org.freedesktop.systemd1";
        const string SYSTEMD_PATH = "/org/freedesktop/systemd1";
        const string MANAGER = "org.freedesktop.systemd1.Manager";

        string[] units = { FIREWALLD_UNIT };
        if (status) {
            call (SYSTEMD, SYSTEMD_PATH, MANAGER, "EnableUnitFiles", new Variant ("(^asbb)", units, false, true));
            call (SYSTEMD, SYSTEMD_PATH, MANAGER, "Reload", null);
            call (SYSTEMD, SYSTEMD_PATH, MANAGER, "StartUnit", new Variant ("(ss)", FIREWALLD_UNIT, "replace"));
        } else {
            call (SYSTEMD, SYSTEMD_PATH, MANAGER, "StopUnit", new Variant ("(ss)", FIREWALLD_UNIT, "replace"));
            call (SYSTEMD, SYSTEMD_PATH, MANAGER, "DisableUnitFiles", new Variant ("(^asb)", units, false));
            call (SYSTEMD, SYSTEMD_PATH, MANAGER, "Reload", null);
        }
    }

    /* --- Rules --- */

    public string get_default_zone () {
        var result = firewalld ("", "getDefaultZone", null);
        if (result == null) {
            return "public";
        }

        return result.get_child_value (0).get_string ();
    }

    /* All zones known to the running firewall. */
    public string[] get_zones () {
        var result = firewalld ("zone", "getZones", null);
        return result != null ? result.get_child_value (0).dup_strv () : new string[0];
    }

    /* Zones that currently have interfaces or sources assigned. */
    private string[] get_active_zones () {
        string[] zones = {};
        var result = firewalld ("zone", "getActiveZones", null);
        if (result != null) {
            var dict = result.get_child_value (0);
            for (size_t i = 0; i < dict.n_children (); i++) {
                zones += dict.get_child_value (i).get_child_value (0).get_string ();
            }
        }

        if (zones.length == 0) {
            zones += get_default_zone ();
        }

        return zones;
    }

    /* Predefined firewalld services (ssh, samba, ...), for the service picker. */
    public string[] get_services () {
        var result = firewalld ("", "listServices", null);
        if (result == null) {
            return new string[0];
        }

        var services = result.get_child_value (0).dup_strv ();
        qsort_with_data<string> (services, sizeof (string), (a, b) => strcmp (a, b));
        return services;
    }

    /* --- Zones, services, panic mode and logging (firewalld's own model) --- */

    public const string TAILSCALE_ZONE = "tailscale";
    public const string TAILSCALE_INTERFACE = "tailscale0";

    // The a{sv} settings of a zone: short, description, target, services, interfaces, sources, ...
    public Variant? get_zone_settings (string zone) {
        var result = firewalld ("zone", "getZoneSettings2", new Variant ("(s)", zone));
        return result != null ? result.get_child_value (0) : null;
    }

    public string get_zone_text (string zone, string key) {
        var settings = get_zone_settings (zone);
        if (settings == null) {
            return "";
        }

        var value = settings.lookup_value (key, VariantType.STRING);
        return value != null ? value.get_string () : "";
    }

    /* Active zones and the interfaces in each, in the order firewalld lists them. */
    public Gee.LinkedList<ZoneInfo> get_active_zone_infos () {
        var infos = new Gee.LinkedList<ZoneInfo> ();
        var result = firewalld ("zone", "getActiveZones", null);
        if (result == null) {
            return infos;
        }

        var dict = result.get_child_value (0);
        for (size_t i = 0; i < dict.n_children (); i++) {
            var entry = dict.get_child_value (i);
            var info = new ZoneInfo ();
            info.name = entry.get_child_value (0).get_string ();

            var members = entry.get_child_value (1);
            var interfaces = members.lookup_value ("interfaces", new VariantType ("as"));
            if (interfaces != null) {
                info.interfaces = interfaces.dup_strv ();
            }
            infos.add (info);
        }

        return infos;
    }

    public class ZoneInfo : GLib.Object {
        public string name = "";
        public string[] interfaces = {};
    }

    public void set_interface_zone (string interface_name, string zone) {
        firewalld ("zone", "changeZoneOfInterface", new Variant ("(ss)", zone, interface_name));
        persist ();
    }

    public void set_default_zone (string zone) {
        firewalld ("", "setDefaultZone", new Variant ("(s)", zone));
    }

    public string[] get_zone_services (string zone) {
        var result = firewalld ("zone", "getServices", new Variant ("(s)", zone));
        return result != null ? result.get_child_value (0).dup_strv () : new string[0];
    }

    public void set_zone_service (string zone, string service, bool enabled) {
        firewalld ("zone", enabled ? "addService" : "removeService",
                   enabled ? new Variant ("(ssi)", zone, service, 0) : new Variant ("(ss)", zone, service));
        persist ();
    }

    /* The name and description of a predefined service. They come from firewalld's own files: asking over D-Bus
     * takes a call per service, and there are hundreds. A service defined elsewhere is shown by its id. */
    public class ServiceText : GLib.Object {
        public string title = "";
        public string description = "";
    }

    private const string SERVICES_DIR = "/usr/lib/firewalld/services";
    private HashTable<string, ServiceText>? service_texts = null;

    public ServiceText get_service_text (string service) {
        if (service_texts == null) {
            service_texts = new HashTable<string, ServiceText> (str_hash, str_equal);
        }

        var text = service_texts[service];
        if (text != null) {
            return text;
        }

        text = new ServiceText ();
        try {
            string xml;
            FileUtils.get_contents (Path.build_filename (SERVICES_DIR, service + ".xml"), out xml);
            text.title = xml_element (xml, "short");
            text.description = xml_element (xml, "description");
        } catch (Error e) {
            debug ("No description for %s: %s", service, e.message);
        }
        if (text.title == "") {
            text.title = service;
        }

        service_texts[service] = text;
        return text;
    }

    private string xml_element (string xml, string name) {
        try {
            MatchInfo info;
            if (new Regex ("<%s>(.*?)</%s>".printf (name, name), RegexCompileFlags.DOTALL).match (xml, 0, out info)) {
                return info.fetch (1).strip ()
                    .replace ("&lt;", "<").replace ("&gt;", ">").replace ("&quot;", "\"")
                    .replace ("&apos;", "'").replace ("&amp;", "&");
            }
        } catch (RegexError e) {
            warning ("%s", e.message);
        }

        return "";
    }

    public bool get_panic_mode () {
        var result = firewalld ("", "queryPanicMode", null);
        return result != null && result.get_child_value (0).get_boolean ();
    }

    public void set_panic_mode (bool enabled) {
        firewalld ("", enabled ? "enablePanicMode" : "disablePanicMode", null);
    }

    public bool get_log_denied () {
        var result = firewalld ("", "getLogDenied", null);
        return result != null && result.get_child_value (0).get_string () != "off";
    }

    public void set_log_denied (bool enabled) {
        var value = enabled ? "all" : "off";
        firewalld ("", "setLogDenied", new Variant ("(s)", value));
        call (FIREWALLD_NAME, FIREWALLD_CONFIG_PATH, "org.freedesktop.DBus.Properties", "Set",
              new Variant ("(ssv)", FIREWALLD_NAME + ".config", "LogDenied", new Variant.string (value)));
    }

    public bool zone_exists (string zone) {
        foreach (unowned var name in get_zones ()) {
            if (name == zone) {
                return true;
            }
        }

        return false;
    }

    /* The permanent target of a zone ("default", "ACCEPT", "%%REJECT%%" or "DROP"), changed in the saved
     * configuration and then applied by reloading. */
    public void set_zone_target (string zone, string target) {
        var path = firewalld ("config", "getZoneByName", new Variant ("(s)", zone), FIREWALLD_CONFIG_PATH);
        if (path == null) {
            return;
        }

        var zone_path = path.get_child_value (0).get_string ();
        var current = firewalld ("config.zone", "getSettings2", null, zone_path);
        if (current == null) {
            return;
        }

        var builder = new VariantBuilder (new VariantType ("a{sv}"));
        var dict = current.get_child_value (0);
        for (size_t i = 0; i < dict.n_children (); i++) {
            var entry = dict.get_child_value (i);
            var key = entry.get_child_value (0).get_string ();
            if (key != "target") {
                builder.add ("{sv}", key, entry.get_child_value (1).get_variant ());
            }
        }
        builder.add ("{sv}", "target", new Variant.string (target));

        if (firewalld ("config.zone", "update2", new Variant ("(a{sv})", builder), zone_path) != null) {
            firewalld ("", "reload", null);
        }
    }

    /* --- Temporary rules ---
     * firewalld drops a rule with a timeout by itself, but `runtimeToPermanent` (run after every other change) would
     * save it for good. So the panel remembers its temporary rules, takes them out of the running firewall while it
     * saves, and puts them back with the time they have left. */

    private class TempEntry : GLib.Object {
        public string zone = "";       // a zone, or a policy name for kind "policy"
        public string kind = "";       // "service", "rich" or "policy"
        public string value = "";
        public int64 expiry = 0;
    }

    private Settings? app_settings = null;

    private Settings get_app_settings () {
        if (app_settings == null) {
            app_settings = new Settings ("io.elementary.settings.security-privacy");
        }

        return app_settings;
    }

    private Gee.LinkedList<TempEntry> load_temps () {
        var list = new Gee.LinkedList<TempEntry> ();
        var now = new DateTime.now_utc ().to_unix ();
        var iter = get_app_settings ().get_value ("temporary-firewall-rules").iterator ();
        string zone, kind, value;
        int64 expiry;
        while (iter.next ("(sssx)", out zone, out kind, out value, out expiry)) {
            if (expiry > now) {
                var entry = new TempEntry ();
                entry.zone = zone;
                entry.kind = kind;
                entry.value = value;
                entry.expiry = expiry;
                list.add (entry);
            }
        }

        return list;
    }

    private void save_temps (Gee.LinkedList<TempEntry> list) {
        var builder = new VariantBuilder (new VariantType ("a(sssx)"));
        foreach (var entry in list) {
            builder.add ("(sssx)", entry.zone, entry.kind, entry.value, entry.expiry);
        }

        get_app_settings ().set_value ("temporary-firewall-rules", builder.end ());
    }

    private void temp_runtime (TempEntry entry, bool add, int timeout) {
        switch (entry.kind) {
            case "service":
                if (add) {
                    firewalld ("zone", "addService", new Variant ("(ssi)", entry.zone, entry.value, timeout));
                } else {
                    firewalld ("zone", "removeService", new Variant ("(ss)", entry.zone, entry.value));
                }
                break;
            case "policy":
                if (add) {
                    firewalld ("policy", "addRichRule", new Variant ("(ssi)", entry.zone, entry.value, timeout));
                } else {
                    firewalld ("policy", "removeRichRule", new Variant ("(ss)", entry.zone, entry.value));
                }
                break;
            default:
                if (add) {
                    firewalld ("zone", "addRichRule", new Variant ("(ssi)", entry.zone, entry.value, timeout));
                } else {
                    firewalld ("zone", "removeRichRule", new Variant ("(ss)", entry.zone, entry.value));
                }
                break;
        }
    }

    // Saves the running configuration without the temporary rules in it
    private void persist () {
        var temps = load_temps ();
        save_temps (temps); // also forgets the ones that already ran out

        foreach (var entry in temps) {
            temp_runtime (entry, false, 0);
        }

        firewalld ("", "runtimeToPermanent", null);

        var now = new DateTime.now_utc ().to_unix ();
        foreach (var entry in temps) {
            var left = (int) (entry.expiry - now);
            if (left > 0) {
                temp_runtime (entry, true, left);
            }
        }
    }

    private void remember_temp (string zone, string kind, string value, int timeout) {
        var temps = load_temps ();
        var entry = new TempEntry ();
        entry.zone = zone;
        entry.kind = kind;
        entry.value = value;
        entry.expiry = new DateTime.now_utc ().to_unix () + timeout;
        temps.add (entry);
        save_temps (temps);
    }

    private void forget_temp (string zone, string kind, string value) {
        var temps = load_temps ();
        var kept = new Gee.LinkedList<TempEntry> ();
        foreach (var entry in temps) {
            if (!(entry.zone == zone && entry.kind == kind && entry.value == value)) {
                kept.add (entry);
            }
        }

        save_temps (kept);
    }

    private int64 temp_expiry (string zone, string kind, string value) {
        foreach (var entry in load_temps ()) {
            if (entry.zone == zone && entry.kind == kind && entry.value == value) {
                return entry.expiry;
            }
        }

        return 0;
    }

    /* --- Policies (traffic between zones) --- */

    public const string TAILNET_FORWARD_POLICY = "oculus-tailscale-forward";

    public class PolicyInfo : GLib.Object {
        public string name = "";
        public string description = "";
        public string target = "";
        public string[] ingress = {};
        public string[] egress = {};
    }

    public Gee.LinkedList<PolicyInfo> get_policies () {
        var list = new Gee.LinkedList<PolicyInfo> ();
        var names = firewalld ("policy", "getPolicies", null);
        if (names == null) {
            return list;
        }

        foreach (unowned var name in names.get_child_value (0).get_strv ()) {
            if (name == EGRESS_POLICY) {
                continue; // Shown as the outgoing custom rules
            }

            var settings = firewalld ("policy", "getPolicySettings", new Variant ("(s)", name));
            if (settings == null) {
                continue;
            }

            var dict = settings.get_child_value (0);
            var info = new PolicyInfo ();
            info.name = name;
            var description = dict.lookup_value ("description", VariantType.STRING);
            var summary = dict.lookup_value ("short", VariantType.STRING);
            info.description = description != null && description.get_string () != "" ? description.get_string ()
                : summary != null ? summary.get_string () : "";
            var target = dict.lookup_value ("target", VariantType.STRING);
            info.target = target != null ? target.get_string () : "";
            var ingress = dict.lookup_value ("ingress_zones", new VariantType ("as"));
            var egress = dict.lookup_value ("egress_zones", new VariantType ("as"));
            info.ingress = ingress != null ? ingress.dup_strv () : new string[0];
            info.egress = egress != null ? egress.dup_strv () : new string[0];
            list.add (info);
        }

        return list;
    }

    public bool policy_exists (string name) {
        var names = firewalld ("policy", "getPolicies", null);
        if (names == null) {
            return false;
        }

        foreach (unowned var existing in names.get_child_value (0).get_strv ()) {
            if (existing == name) {
                return true;
            }
        }

        return false;
    }

    /* Lets devices on the tailnet reach other networks through this computer (a Tailscale exit node or subnet router). */
    public void set_tailnet_forwarding (bool enabled) {
        if (enabled) {
            if (policy_exists (TAILNET_FORWARD_POLICY)) {
                return;
            }

            var settings = new VariantBuilder (new VariantType ("a{sv}"));
            settings.add ("{sv}", "target", new Variant.string ("ACCEPT"));
            settings.add ("{sv}", "ingress_zones", new Variant.strv ({ TAILSCALE_ZONE }));
            settings.add ("{sv}", "egress_zones", new Variant.strv ({ "ANY" }));
            settings.add ("{sv}", "masquerade", new Variant.boolean (true));
            settings.add ("{sv}", "description", new Variant.string ("Lets Tailscale devices use this computer as an exit node or subnet router"));
            if (firewalld ("config", "addPolicy", new Variant ("(sa{sv})", TAILNET_FORWARD_POLICY, settings), FIREWALLD_CONFIG_PATH) != null) {
                firewalld ("", "reload", null);
            }
        } else {
            var path = firewalld ("config", "getPolicyByName", new Variant ("(s)", TAILNET_FORWARD_POLICY), FIREWALLD_CONFIG_PATH);
            if (path != null) {
                firewalld ("config.policy", "remove", null, path.get_child_value (0).get_string ());
                firewalld ("", "reload", null);
            }
        }
    }

    public bool is_running () {
        return get_status ();
    }

    private bool egress_policy_exists () {
        var names = firewalld ("config", "getPolicyNames", null, FIREWALLD_CONFIG_PATH);
        if (names == null) {
            return false;
        }

        foreach (unowned var name in names.get_child_value (0).get_strv ()) {
            if (name == EGRESS_POLICY) {
                return true;
            }
        }

        return false;
    }

    // Firewalld zones only filter incoming traffic. Outgoing rules live in a policy from HOST to ANY.
    private bool ensure_egress_policy () {
        if (egress_policy_exists ()) {
            return true;
        }

        var settings = new VariantBuilder (new VariantType ("a{sv}"));
        settings.add ("{sv}", "target", new Variant.string ("CONTINUE"));
        settings.add ("{sv}", "ingress_zones", new Variant.strv ({ "HOST" }));
        settings.add ("{sv}", "egress_zones", new Variant.strv ({ "ANY" }));
        settings.add ("{sv}", "description", new Variant.string ("Outgoing rules managed by Security & Privacy settings"));

        if (firewalld ("config", "addPolicy", new Variant ("(sa{sv})", EGRESS_POLICY, settings), FIREWALLD_CONFIG_PATH) == null) {
            return false;
        }

        // Make the new permanent policy active
        firewalld ("", "reload", null);
        return true;
    }

    public Gee.LinkedList<Rule> get_rules () {
        var rules = read_rules ();
        foreach (var rule in rules) {
            var zone = rule.zone != "" ? rule.zone : get_default_zone ();
            if (rule.service != "") {
                rule.expires = temp_expiry (zone, "service", rule.service);
            } else {
                foreach (var rich in rule.get_rich_rules ()) {
                    var kind = rule.direction == Rule.Direction.OUT ? "policy" : "rich";
                    var holder = rule.direction == Rule.Direction.OUT ? EGRESS_POLICY : zone;
                    var expiry = temp_expiry (holder, kind, rich);
                    if (expiry > 0) {
                        rule.expires = expiry;
                    }
                }
            }
        }

        return rules;
    }

    private Gee.LinkedList<Rule> read_rules () {
        var rules = new Gee.LinkedList<Rule> ();

        if (!get_status ()) {
            return rules;
        }

        foreach (var zone in get_active_zones ()) {
            // Plain ports opened in the zone
            var ports = firewalld ("zone", "getPorts", new Variant ("(s)", zone));
            if (ports != null) {
                var iter = ports.get_child_value (0).iterator ();
                Variant? port_entry = null;
                while ((port_entry = iter.next_value ()) != null) {
                    var rule = new Rule ();
                    rule.zone = zone;
                    rule.action = Rule.Action.ALLOW;
                    rule.direction = Rule.Direction.IN;
                    rule.version = Rule.Version.BOTH;
                    rule.to_ports = port_entry.get_child_value (0).get_string ();
                    rule.protocol = Rule.protocol_from_string (port_entry.get_child_value (1).get_string ());
                    rule.plain_port = true;
                    rules.add (rule);
                }
            }

            var services = firewalld ("zone", "getServices", new Variant ("(s)", zone));
            if (services != null) {
                foreach (unowned var service in services.get_child_value (0).get_strv ()) {
                    var rule = new Rule ();
                    rule.zone = zone;
                    rule.service = service;
                    rule.action = Rule.Action.ALLOW;
                    rule.direction = Rule.Direction.IN;
                    rule.protocol = Rule.Protocol.BOTH;
                    rules.add (rule);
                }
            }

            var zone_rules = firewalld ("zone", "getRichRules", new Variant ("(s)", zone));
            if (zone_rules != null) {
                foreach (unowned var line in zone_rules.get_child_value (0).get_strv ()) {
                    var rule = Rule.parse_rich_rule (line, Rule.Direction.IN);
                    if (rule != null) {
                        rule.zone = zone;
                        rules.add (rule);
                    }
                }
            }
        }

        if (egress_policy_exists ()) {
            var policy_rules = firewalld ("policy", "getRichRules", new Variant ("(s)", EGRESS_POLICY));
            if (policy_rules != null) {
                foreach (unowned var line in policy_rules.get_child_value (0).get_strv ()) {
                    var rule = Rule.parse_rich_rule (line, Rule.Direction.OUT);
                    if (rule != null) {
                        rules.add (rule);
                    }
                }
            }
        }

        return rules;
    }

    public void remove_rule (Rule rule) {
        var zone = rule.zone != "" ? rule.zone : get_default_zone ();

        if (rule.service != "") {
            forget_temp (zone, "service", rule.service);
            firewalld ("zone", "removeService", new Variant ("(ss)", zone, rule.service));
        } else if (rule.plain_port) {
            foreach (var protocol in rule.get_protocol_names ()) {
                firewalld ("zone", "removePort", new Variant ("(sss)", zone, rule.to_ports, protocol));
            }
        } else {
            foreach (var rich_rule in rule.get_rich_rules ()) {
                if (rule.direction == Rule.Direction.OUT) {
                    forget_temp (EGRESS_POLICY, "policy", rich_rule);
                    firewalld ("policy", "removeRichRule", new Variant ("(ss)", EGRESS_POLICY, rich_rule));
                } else {
                    forget_temp (zone, "rich", rich_rule);
                    firewalld ("zone", "removeRichRule", new Variant ("(ss)", zone, rich_rule));
                }
            }
        }

        persist ();
    }

    public void add_rule (Rule rule) {
        var zone = rule.zone != "" ? rule.zone : get_default_zone ();

        if (rule.service != "") {
            firewalld ("zone", "addService", new Variant ("(ssi)", zone, rule.service, rule.timeout));
            if (rule.timeout > 0) {
                remember_temp (zone, "service", rule.service, rule.timeout);
            } else {
                persist ();
            }
            return;
        }

        if (rule.direction == Rule.Direction.OUT && !ensure_egress_policy ()) {
            warning ("Unable to create the outgoing firewall policy");
            return;
        }

        foreach (var rich_rule in rule.get_rich_rules ()) {
            if (rule.direction == Rule.Direction.OUT) {
                firewalld ("policy", "addRichRule", new Variant ("(ssi)", EGRESS_POLICY, rich_rule, rule.timeout));
                if (rule.timeout > 0) {
                    remember_temp (EGRESS_POLICY, "policy", rich_rule, rule.timeout);
                }
            } else {
                firewalld ("zone", "addRichRule", new Variant ("(ssi)", zone, rich_rule, rule.timeout));
                if (rule.timeout > 0) {
                    remember_temp (zone, "rich", rich_rule, rule.timeout);
                }
            }
        }

        // A temporary rule must not be saved: firewalld removes it when its time runs out
        if (rule.timeout == 0) {
            persist ();
        }
    }

    public class Rule : GLib.Object {
        public enum Action {
            ALLOW,
            DENY,
            REJECT
        }

        public enum Protocol {
            UDP,
            TCP,
            BOTH
        }

        public enum Direction {
            IN,
            OUT
        }

        public enum Version {
            IPV4,
            IPV6,
            BOTH
        }

        public Action action;
        public Protocol protocol;
        public Direction direction;
        public string to_ports = "";
        public string from_ports = "";
        public string to = "";
        public string from = "";
        public Version version = Version.BOTH;
        // Zone the rule lives in; empty means the default zone. Ignored for outgoing rules (policy).
        public string zone = "";
        // A predefined firewalld service (zone.addService), instead of ports
        public string service = "";
        // Rich rule priority: lower is evaluated first. Deny/reject rules default to DENY_PRIORITY in the UI.
        public int priority = 0;
        // A port opened directly with zone.addPort (not a rich rule)
        public bool plain_port = false;

        // Seconds the rule stays open when it is added (0 = until removed), and for a listed rule, when it expires (unix time, 0 = never)
        public int timeout = 0;
        public int64 expires = 0;
        // The rule exactly as firewalld reported it, used to remove it again
        private string[] raw_rich_rules = {};

        public Rule () {

        }

        public static Protocol protocol_from_string (string name) {
            switch (name) {
                case "udp":
                    return Protocol.UDP;
                case "tcp":
                    return Protocol.TCP;
                default:
                    return Protocol.BOTH;
            }
        }

        public string[] get_protocol_names () {
            switch (protocol) {
                case Protocol.UDP:
                    return { "udp" };
                case Protocol.TCP:
                    return { "tcp" };
                default:
                    return { "tcp", "udp" };
            }
        }

        /* One rich rule per protocol, since a rich rule's port element names a single protocol. */
        public string[] get_rich_rules () {
            if (raw_rich_rules.length > 0) {
                return raw_rich_rules;
            }

            string[] result = {};
            foreach (var proto in get_protocol_names ()) {
                var builder = new StringBuilder ("rule");

                if (priority != 0) {
                    builder.append_printf (" priority=\"%d\"", priority);
                }

                if (version == Version.IPV4) {
                    builder.append (" family=\"ipv4\"");
                } else if (version == Version.IPV6) {
                    builder.append (" family=\"ipv6\"");
                } else if (to != "" || from != "") {
                    // An address element requires an explicit family
                    var address = to != "" ? to : from;
                    builder.append (address.contains (":") ? " family=\"ipv6\"" : " family=\"ipv4\"");
                }

                if (from != "" && !from.contains ("Anywhere")) {
                    builder.append_printf (" source address=\"%s\"", from);
                }

                if (to != "" && !to.contains ("Anywhere")) {
                    builder.append_printf (" destination address=\"%s\"", to);
                }

                if (to_ports != "") {
                    builder.append_printf (" port port=\"%s\" protocol=\"%s\"", to_ports.replace (":", "-"), proto);
                } else {
                    builder.append_printf (" protocol value=\"%s\"", proto);
                }

                switch (action) {
                    case Action.DENY:
                        builder.append (" drop");
                        break;
                    case Action.REJECT:
                        builder.append (" reject");
                        break;
                    default:
                        builder.append (" accept");
                        break;
                }

                result += builder.str;
            }

            return result;
        }

        private static string? match_attribute (string rule, string pattern) {
            try {
                MatchInfo info;
                var regex = new Regex (pattern);
                if (regex.match (rule, 0, out info)) {
                    return info.fetch (1);
                }
            } catch (Error e) {
                warning ("Invalid pattern %s: %s", pattern, e.message);
            }

            return null;
        }

        /* Parses a rich rule as returned by firewalld. Returns null for rules this panel can't represent
         * (services, ICMP, forwards, logging, ...). */
        public static Rule? parse_rich_rule (string rich_rule, Direction direction) {
            var rule = new Rule ();
            rule.direction = direction;
            rule.raw_rich_rules = { rich_rule };

            var port = match_attribute (rich_rule, """port port="([^"]+)"""");
            if (port == null || " service name" in rich_rule || " icmp" in rich_rule ||
                " forward-port" in rich_rule || " masquerade" in rich_rule || " log" in rich_rule) {
                return null;
            }

            if (rich_rule.has_suffix (" drop")) {
                rule.action = Action.DENY;
            } else if (rich_rule.has_suffix (" reject") || " reject " in rich_rule) {
                rule.action = Action.REJECT;
            } else if (rich_rule.has_suffix (" accept")) {
                rule.action = Action.ALLOW;
            } else {
                return null;
            }

            var family = match_attribute (rich_rule, """family="(ipv[46])"""");
            rule.version = family == "ipv4" ? Version.IPV4 : (family == "ipv6" ? Version.IPV6 : Version.BOTH);
            rule.from = match_attribute (rich_rule, """source address="([^"]+)"""") ?? "";
            rule.to = match_attribute (rich_rule, """destination address="([^"]+)"""") ?? "";
            rule.to_ports = port;
            rule.priority = int.parse (match_attribute (rich_rule, """priority="(-?\d+)"""") ?? "0");
            rule.protocol = protocol_from_string (match_attribute (rich_rule, """port port="[^"]+" protocol="([^"]+)"""") ?? "");

            return rule;
        }
    }
}
