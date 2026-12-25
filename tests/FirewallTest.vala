// The firewall logic against a stand-in for firewalld and systemd, on a private bus that doubles as the system bus

using SecurityPrivacy;

private const string SSH = "rule family=\"ipv4\" port port=\"22\" protocol=\"tcp\" drop";
private const string LOG_DOMAIN = "com.oculusdesktop.settings.security-privacy";

// Every call is recorded, and answered with what `replies` holds for the method
private Mutex mutex;
private GenericArray<string> calls;
private HashTable<string, Variant> replies;
private HashTable<string, string> failures;

private DBusMessage? on_message (DBusConnection connection, owned DBusMessage message, bool incoming) {
    if (!incoming || message.get_message_type () != DBusMessageType.METHOD_CALL) {
        return message;
    }
    var method = message.get_member ();
    var body = message.get_body ();
    mutex.lock ();
    calls.add (body != null ? "%s %s".printf (method, body.print (false)) : method);
    var failure = failures[method];
    var reply = replies[method];
    mutex.unlock ();

    var answer = new DBusMessage.method_reply (message);
    if (failure != null) {
        answer = new DBusMessage.method_error_literal (message, "org.fedoraproject.FirewallD1.Exception", failure);
    } else if (reply != null) {
        answer.set_body (reply);
    }
    try {
        connection.send_message (answer, DBusSendMessageFlags.NONE, null);
    } catch (Error e) {
        error ("%s", e.message);
    }
    return null;
}

private void reply (string method, string value) {
    try {
        mutex.lock ();
        replies[method] = Variant.parse (null, value);
        mutex.unlock ();
    } catch (VariantParseError e) {
        error ("%s: %s", method, e.message);
    }
}

// The calls made so far that start with `prefix`
private string[] made (string prefix) {
    string[] found = {};
    mutex.lock ();
    for (int i = 0; i < calls.length; i++) {
        if (calls[i].has_prefix (prefix)) {
            found += calls[i];
        }
    }
    mutex.unlock ();
    return found;
}

private void reset () {
    mutex.lock ();
    calls.length = 0;
    replies.remove_all ();
    failures.remove_all ();
    mutex.unlock ();
    new Settings ("io.elementary.settings.security-privacy").reset ("temporary-firewall-rules");
    FirewallHelpers.last_error = null;

    reply ("Get", "(<'RUNNING'>,)");
    reply ("getDefaultZone", "('home',)");
    reply ("getZones", "(['home', 'public'],)");
    reply ("getActiveZones", "({'home': {'interfaces': ['eth0', 'wlan0']}},)");
    reply ("getPorts", "([['8080', 'tcp']],)");
    reply ("getServices", "(['ssh'],)");
    reply ("getRichRules", "(@as [],)");
    reply ("getPolicyNames", "(@as [],)");
    reply ("getPolicies", "(@as [],)");
    reply ("getZoneSettings2", "(@a{sv} {},)");
    reply ("listServices", "(@as [],)");
    reply ("queryPanicMode", "(false,)");
    reply ("getLogDenied", "('off',)");
}

private void rich_rules_are_written_as_firewalld_expects () {
    var rule = new FirewallHelpers.Rule ();
    rule.action = DENY;
    rule.protocol = BOTH;
    rule.to_ports = "1000:2000";
    rule.from = "10.0.0.0/8";
    rule.priority = FirewallHelpers.DENY_PRIORITY;
    var written = rule.get_rich_rules ();
    assert_cmpint (written.length, EQ, 2);
    assert_cmpstr (
        written[0], EQ,
        "rule priority=\"-10\" family=\"ipv4\" source address=\"10.0.0.0/8\" port port=\"1000-2000\" protocol=\"tcp\" drop"
    );
    assert_true (written[1].has_suffix ("protocol=\"udp\" drop"));

    var reject = new FirewallHelpers.Rule ();
    reject.action = REJECT;
    reject.protocol = UDP;
    reject.to = "fe80::1";
    assert_cmpstr (
        reject.get_rich_rules ()[0], EQ,
        "rule family=\"ipv6\" destination address=\"fe80::1\" protocol value=\"udp\" reject"
    );

    var anywhere = new FirewallHelpers.Rule ();
    anywhere.action = ALLOW;
    anywhere.protocol = TCP;
    anywhere.version = IPV6;
    anywhere.from = "Anywhere";
    anywhere.to_ports = "80";
    assert_cmpstr (anywhere.get_rich_rules ()[0], EQ, "rule family=\"ipv6\" port port=\"80\" protocol=\"tcp\" accept");
}

private void rich_rules_are_read_back () {
    var rule = FirewallHelpers.Rule.parse_rich_rule (
        "rule priority=\"-10\" family=\"ipv4\" source address=\"10.0.0.1\" destination address=\"10.0.0.2\" " +
        "port port=\"53\" protocol=\"udp\" reject", OUT
    );
    assert_true (rule.action == REJECT && rule.direction == OUT && rule.version == IPV4 && rule.protocol == UDP);
    assert_cmpstr (rule.from, EQ, "10.0.0.1");
    assert_cmpstr (rule.to, EQ, "10.0.0.2");
    assert_cmpstr (rule.to_ports, EQ, "53");
    assert_cmpint (rule.priority, EQ, -10);
    // What is removed is exactly what firewalld reported
    assert_true (rule.get_rich_rules ()[0].has_prefix ("rule priority=\"-10\""));
    assert_true (FirewallHelpers.Rule.parse_rich_rule (SSH, IN).action == DENY);

    // Rules the page cannot show are left alone
    foreach (unowned var other in new string[] {
        "rule service name=\"ssh\" accept",
        "rule port port=\"22\" protocol=\"tcp\" log accept",
        "rule port port=\"22\" protocol=\"tcp\" mark set=\"1\"",
        "rule protocol value=\"icmp\" accept"
    }) {
        assert_null (FirewallHelpers.Rule.parse_rich_rule (other, IN));
    }
}

private void reads_the_state_of_firewalld () {
    assert_true (FirewallHelpers.get_status ());
    assert_true (FirewallHelpers.is_running ());
    reply ("Get", "(<'FAILED'>,)");
    assert_false (FirewallHelpers.get_status ());
    assert_cmpuint (FirewallHelpers.get_rules ().size, EQ, 0);

    assert_cmpstr (FirewallHelpers.get_default_zone (), EQ, "home");
    assert_true (FirewallHelpers.zone_exists ("public"));
    assert_false (FirewallHelpers.zone_exists ("dmz"));
    reply ("getZoneSettings2", "({'short': <'Home'>, 'target': <'default'>},)");
    assert_cmpstr (FirewallHelpers.get_zone_text ("home", "short"), EQ, "Home");
    assert_cmpstr (FirewallHelpers.get_zone_text ("home", "description"), EQ, "");
    reply ("listServices", "(['samba', 'http', 'ssh'],)");
    assert_cmpstr (string.joinv (",", FirewallHelpers.get_services ()), EQ, "http,samba,ssh");
    var zones = FirewallHelpers.get_active_zone_infos ();
    assert_cmpstr (zones.first ().name, EQ, "home");
    assert_cmpstr (string.joinv (",", zones.first ().interfaces), EQ, "eth0,wlan0");
    reply ("queryPanicMode", "(true,)");
    reply ("getLogDenied", "('off',)");
    assert_true (FirewallHelpers.get_panic_mode ());
    assert_false (FirewallHelpers.get_log_denied ());
    assert_cmpstr (FirewallHelpers.get_service_text ("no-such-service").title, EQ, "no-such-service");
}

private void a_failed_call_keeps_the_message () {
    mutex.lock ();
    failures["setDefaultZone"] = "INVALID_ZONE: dmz";
    mutex.unlock ();
    Test.expect_message (LOG_DOMAIN, LogLevelFlags.LEVEL_WARNING, "*setDefaultZone failed*");
    FirewallHelpers.set_default_zone ("dmz");
    Test.assert_expected_messages ();
    assert_cmpstr (FirewallHelpers.last_error, EQ, "INVALID_ZONE: dmz");
}

// The unit changes, in order, as systemd receives them
private string[] systemd_calls () {
    string[] found = {};
    mutex.lock ();
    for (int i = 0; i < calls.length; i++) {
        var method = calls[i].split (" ")[0];
        if (method.has_suffix ("UnitFiles") || method.has_suffix ("Unit") || method == "Reload") {
            found += calls[i];
        }
    }
    mutex.unlock ();
    return found;
}

private void switching_on_and_off_goes_through_systemd () {
    FirewallHelpers.set_status (true);
    assert_cmpstr (
        string.joinv ("; ", systemd_calls ()), EQ,
        "EnableUnitFiles (['firewalld.service'], false, true); Reload; StartUnit ('firewalld.service', 'replace')"
    );

    reset ();
    FirewallHelpers.set_status (false);
    assert_cmpstr (
        string.joinv ("; ", systemd_calls ()), EQ,
        "StopUnit ('firewalld.service', 'replace'); DisableUnitFiles (['firewalld.service'], false); Reload"
    );
    assert_null (FirewallHelpers.last_error);
}

private void lists_ports_services_and_rules () {
    reply ("getRichRules", "(['%s', 'rule service name=\"x\" accept'],)".printf (SSH));
    reply ("getPolicyNames", "(['oculus-egress'],)");
    var rules = FirewallHelpers.get_rules ();
    // A port, a service, a rich rule in the zone, and the same line again as an outgoing rule
    assert_cmpint (rules.size, EQ, 4);
    assert_true (rules[0].plain_port && rules[0].to_ports == "8080" && rules[0].protocol == TCP);
    assert_cmpstr (rules[1].service, EQ, "ssh");
    assert_true (rules[2].direction == IN && rules[2].action == DENY);
    assert_true (rules[3].direction == OUT);

    foreach (var rule in rules) {
        FirewallHelpers.remove_rule (rule);
    }
    assert_cmpstr (made ("removePort")[0], EQ, "removePort ('home', '8080', 'tcp')");
    assert_cmpstr (made ("removeService")[0], EQ, "removeService ('home', 'ssh')");
    assert_cmpuint (made ("removeRichRule").length, EQ, 2);
    assert_true (made ("removeRichRule")[1].has_prefix ("removeRichRule ('oculus-egress',"));
    assert_cmpuint (made ("runtimeToPermanent").length, EQ, 4);
}

// A rule with a time limit must never end up in the saved configuration
private void temporary_rules_are_not_saved () {
    var rule = new FirewallHelpers.Rule ();
    rule.service = "ssh";
    rule.timeout = 600;
    FirewallHelpers.add_rule (rule);
    assert_true (made ("addService")[0].has_suffix ("'ssh', 600)"));
    assert_cmpuint (made ("runtimeToPermanent").length, EQ, 0);
    var listed = FirewallHelpers.get_rules ()[1];
    assert_true (listed.expires > new DateTime.now_utc ().to_unix () + 500);

    mutex.lock ();
    calls.length = 0;
    mutex.unlock ();
    FirewallHelpers.set_zone_service ("home", "http", true);
    mutex.lock ();
    string order = "";
    for (int i = 0; i < calls.length; i++) {
        order += calls[i].split (" ")[0] + ",";
    }
    mutex.unlock ();
    // Taken out, saved, put back with the time it has left
    assert_cmpstr (order, EQ, "addService,removeService,runtimeToPermanent,addService,");
    assert_true (made ("addService")[1].contains ("'ssh', "));

    FirewallHelpers.remove_rule (listed);
    var saved = new Settings ("io.elementary.settings.security-privacy").get_value ("temporary-firewall-rules");
    assert_cmpuint ((uint) saved.n_children (), EQ, 0);
}

private void outgoing_rules_live_in_a_policy () {
    var rule = new FirewallHelpers.Rule ();
    rule.direction = OUT;
    rule.action = DENY;
    rule.protocol = TCP;
    rule.to_ports = "25";
    FirewallHelpers.add_rule (rule);
    assert_true (made ("addPolicy")[0].contains ("'oculus-egress'"));
    assert_cmpuint (made ("reload").length, EQ, 1);
    assert_true (made ("addRichRule")[0].has_prefix ("addRichRule ('oculus-egress', "));
    assert_cmpuint (made ("runtimeToPermanent").length, EQ, 1);

    reset ();
    mutex.lock ();
    failures["addPolicy"] = "NOT_AUTHORIZED";
    mutex.unlock ();
    Test.expect_message (LOG_DOMAIN, LogLevelFlags.LEVEL_WARNING, "*addPolicy failed*");
    Test.expect_message (LOG_DOMAIN, LogLevelFlags.LEVEL_WARNING, "*Unable to create the outgoing*");
    FirewallHelpers.add_rule (rule);
    Test.assert_expected_messages ();
    assert_cmpuint (made ("addRichRule").length, EQ, 0);
}

private void zone_interface_and_logging_changes () {
    FirewallHelpers.set_interface_zone ("eth0", "public");
    assert_cmpstr (made ("changeZoneOfInterface")[0], EQ, "changeZoneOfInterface ('public', 'eth0')");
    FirewallHelpers.set_panic_mode (true);
    FirewallHelpers.set_panic_mode (false);
    assert_cmpuint (made ("enablePanicMode").length, EQ, 1);
    assert_cmpuint (made ("disablePanicMode").length, EQ, 1);
    FirewallHelpers.set_log_denied (true);
    assert_cmpstr (made ("setLogDenied")[0], EQ, "setLogDenied ('all',)");
    assert_true (made ("Set ")[0].contains ("<'all'>"));

    // Only the target changes; the rest of the zone is written back as it was
    reply ("getZoneByName", "(objectpath '/org/fedoraproject/FirewallD1/config/zone/3',)");
    reply ("getSettings2", "({'target': <'default'>, 'short': <'Tailscale'>},)");
    FirewallHelpers.set_zone_target ("tailscale", "ACCEPT");
    assert_cmpstr (made ("update2")[0], EQ, "update2 ({'short': <'Tailscale'>, 'target': <'ACCEPT'>},)");
}

private void exit_node_forwarding_is_a_policy () {
    FirewallHelpers.set_tailnet_forwarding (true);
    var added = made ("addPolicy")[0];
    assert_true (added.contains ("'oculus-tailscale-forward'") && added.contains ("'masquerade': <true>"));

    reset ();
    reply ("getPolicies", "(['oculus-tailscale-forward'],)");
    FirewallHelpers.set_tailnet_forwarding (true);
    assert_cmpuint (made ("addPolicy").length, EQ, 0);
    reply ("getPolicyByName", "(objectpath '/org/fedoraproject/FirewallD1/config/policy/1',)");
    FirewallHelpers.set_tailnet_forwarding (false);
    assert_cmpuint (made ("remove").length, EQ, 1);
    assert_cmpuint (made ("reload").length, EQ, 1);
}

private void other_policies_are_described () {
    reply ("getPolicies", "(['oculus-egress', 'forward'],)");
    reply ("getPolicySettings",
        "({'short': <'Forwarding'>, 'target': <'ACCEPT'>, 'ingress_zones': <['home']>, 'egress_zones': <['ANY']>},)");
    var policies = FirewallHelpers.get_policies ();
    // The outgoing-rules policy is shown as rules, not as a policy
    assert_cmpint (policies.size, EQ, 1);
    assert_cmpstr (policies[0].description, EQ, "Forwarding");
    assert_cmpstr (policies[0].ingress[0], EQ, "home");
    assert_cmpstr (policies[0].target, EQ, "ACCEPT");
}

private void loading_reads_ahead () {
    var loop = new MainLoop ();
    FirewallHelpers.load.begin (() => loop.quit ());
    loop.run ();
    var asked = made ("getDefaultZone").length;
    assert_cmpuint (asked, GE, 1);
    // Answered from what was read, without asking again
    reply ("getDefaultZone", "('public',)");
    assert_cmpstr (FirewallHelpers.get_default_zone (), EQ, "home");
    assert_cmpuint (made ("getDefaultZone").length, EQ, asked);
    FirewallHelpers.done_loading ();
    assert_cmpstr (FirewallHelpers.get_default_zone (), EQ, "public");
}

/* Each case starts with firewalld running with its usual zones, and nothing asked of it yet */
private void set_up (void* fixture) {
    reset ();
}

private void tear_down (void* fixture) {
    FirewallHelpers.done_loading ();
}

public static int main (string[] args) {
    if (Environment.find_program_in_path ("dbus-daemon") == null) {
        return 77;
    }
    var test_bus = new TestDBus (TestDBusFlags.NONE);
    test_bus.up ();
    Environment.set_variable ("DBUS_SYSTEM_BUS_ADDRESS", test_bus.get_bus_address (), true);

    Test.init (ref args);
    Log.set_always_fatal (LogLevelFlags.LEVEL_ERROR | LogLevelFlags.LEVEL_CRITICAL);

    calls = new GenericArray<string> ();
    replies = new HashTable<string, Variant> (str_hash, str_equal);
    failures = new HashTable<string, string> (str_hash, str_equal);
    DBusConnection fake;
    try {
        // The filter runs on GDBus's own thread, so the program's blocking calls are answered
        fake = new DBusConnection.for_address_sync (
            test_bus.get_bus_address (),
            DBusConnectionFlags.AUTHENTICATION_CLIENT | DBusConnectionFlags.MESSAGE_BUS_CONNECTION
        );
        fake.add_filter (on_message);
        foreach (unowned var name in new string[] { "org.fedoraproject.FirewallD1", "org.freedesktop.systemd1" }) {
            fake.call_sync (
                "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName",
                new Variant ("(su)", name, (uint32) 4), null, DBusCallFlags.NONE, -1
            );
        }
    } catch (Error e) {
        error ("%s", e.message);
    }

    var rules_suite = new TestSuite ("rules");
    var firewalld_suite = new TestSuite ("firewalld");
    rules_suite.add (new TestCase ("write", set_up, (fixture) => rich_rules_are_written_as_firewalld_expects (), tear_down));
    rules_suite.add (new TestCase ("read", set_up, (fixture) => rich_rules_are_read_back (), tear_down));
    firewalld_suite.add (new TestCase ("state", set_up, (fixture) => reads_the_state_of_firewalld (), tear_down));
    firewalld_suite.add (new TestCase ("failure", set_up, (fixture) => a_failed_call_keeps_the_message (), tear_down));
    firewalld_suite.add (new TestCase ("on-off", set_up, (fixture) => switching_on_and_off_goes_through_systemd (), tear_down));
    firewalld_suite.add (new TestCase ("list-remove", set_up, (fixture) => lists_ports_services_and_rules (), tear_down));
    firewalld_suite.add (new TestCase ("temporary", set_up, (fixture) => temporary_rules_are_not_saved (), tear_down));
    firewalld_suite.add (new TestCase ("outgoing", set_up, (fixture) => outgoing_rules_live_in_a_policy (), tear_down));
    firewalld_suite.add (new TestCase ("changes", set_up, (fixture) => zone_interface_and_logging_changes (), tear_down));
    firewalld_suite.add (new TestCase ("forwarding", set_up, (fixture) => exit_node_forwarding_is_a_policy (), tear_down));
    firewalld_suite.add (new TestCase ("policies", set_up, (fixture) => other_policies_are_described (), tear_down));
    firewalld_suite.add (new TestCase ("load", set_up, (fixture) => loading_reads_ahead (), tear_down));
    TestSuite.get_root ().add_suite ((owned) rules_suite);
    TestSuite.get_root ().add_suite ((owned) firewalld_suite);
    var result = Test.run ();
    test_bus.stop ();
    return result;
}
