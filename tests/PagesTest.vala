// Each page as a person uses it: what it shows for what the services say, and what it asks of them

using SecurityPrivacy;

private const string LOG_DOMAIN = "com.oculusdesktop.settings.security-privacy";

private string root;

/* --- Waiting and finding widgets --- */

private delegate bool Condition ();

private void wait_for (Condition condition, string what) {
    var deadline = get_monotonic_time () + 10 * TimeSpan.SECOND;
    while (!condition ()) {
        if (get_monotonic_time () > deadline) {
            error ("Timed out waiting for %s", what);
        }
        if (!MainContext.default ().iteration (false)) {
            Thread.usleep (2000);
        }
    }
}

private void settle () {
    var deadline = get_monotonic_time () + 200 * TimeSpan.MILLISECOND;
    while (get_monotonic_time () < deadline) {
        if (!MainContext.default ().iteration (false)) {
            Thread.usleep (2000);
        }
    }
}

private void collect (Gtk.Widget widget, Type type, GenericArray<Gtk.Widget> found) {
    if (widget.get_type ().is_a (type)) {
        found.add (widget);
    }
    for (var child = widget.get_first_child (); child != null; child = child.get_next_sibling ()) {
        collect (child, type, found);
    }
}

private GenericArray<Gtk.Widget> all (Gtk.Widget widget, Type type) {
    var found = new GenericArray<Gtk.Widget> ();
    collect (widget, type, found);
    return found;
}

// Every text on the page that is shown: labels in widgets that are visible
private bool shows (Gtk.Widget widget, string text) {
    var listed1 = all (widget, typeof (Gtk.Label));
    foreach (unowned var each in listed1.data) {
        var label = (Gtk.Label) each;
        if (label.label == text) {
            Gtk.Widget? up = label;
            while (up != null && up != widget && up.visible && up.get_child_visible ()) {
                up = up.get_parent ();
            }
            if (up == widget) {
                return true;
            }
        }
    }
    return false;
}

private Gtk.Button button (Gtk.Widget widget, string? label) {
    var listed2 = all (widget, typeof (Gtk.Button));
    foreach (unowned var each in listed2.data) {
        var found = (Gtk.Button) each;
        if (label != null ? found.label == label : found.icon_name == "user-trash-symbolic") {
            return found;
        }
    }
    error ("No button %s", label ?? "(delete)");
}

private Adw.PreferencesRow? find_row (Gtk.Widget widget, string title) {
    var listed3 = all (widget, typeof (Adw.PreferencesRow));
    foreach (unowned var each in listed3.data) {
        if (((Adw.PreferencesRow) each).title == title) {
            return (Adw.PreferencesRow) each;
        }
    }
    return null;
}

private Adw.PreferencesRow row (Gtk.Widget widget, string title) {
    var found = find_row (widget, title);
    if (found == null) {
        error ("No row %s", title);
    }
    return found;
}

private Adw.Banner banner (Gtk.Widget widget, string button_label) {
    var listed4 = all (widget, typeof (Adw.Banner));
    foreach (unowned var each in listed4.data) {
        if (((Adw.Banner) each).button_label == button_label) {
            return (Adw.Banner) each;
        }
    }
    error ("No banner with %s", button_label);
}

private Gtk.Window show (Gtk.Widget page) {
    var window = new Gtk.Window () {
        child = page,
        default_width = 900,
        default_height = 700
    };
    window.present ();
    wait_for (() => page.get_mapped (), "the page to show");
    return window;
}

private void put (string path, string contents) {
    try {
        DirUtils.create_with_parents (Path.get_dirname (path), 0700);
        FileUtils.set_contents (path, contents);
    } catch (Error e) {
        error ("%s", e.message);
    }
}

private string contents_of (string path) {
    try {
        string contents;
        FileUtils.get_contents (path, out contents);
        return contents;
    } catch (Error e) {
        // Not written yet
        return "";
    }
}

/* --- Locking and housekeeping --- */

private void locking_switches_are_the_settings () {
    var privacy = new Settings ("org.gnome.desktop.privacy");
    var screensaver = new Settings ("org.gnome.desktop.screensaver");
    var elementary = new Settings ("io.elementary.desktop.screensaver");
    screensaver.set_boolean ("lock-enabled", false);
    privacy.set_boolean ("usb-protection", true);

    var page = new LockPanel ();
    var switches = all (page.child, typeof (Gtk.Switch));
    assert_cmpuint (switches.length, EQ, 3);
    var suspend = (Gtk.Switch) switches[0];
    var screen_off = (Gtk.Switch) switches[1];
    var usb = (Gtk.Switch) switches[2];
    assert_false (screen_off.active);
    assert_true (usb.active);
    assert_true (page.description.contains ("USB"));

    suspend.active = true;
    screen_off.active = true;
    usb.active = false;
    assert_true (elementary.get_boolean ("lock-on-suspend"));
    assert_true (screensaver.get_boolean ("lock-enabled"));
    assert_false (privacy.get_boolean ("usb-protection"));
}

private void housekeeping_says_how_much_is_cleaned () {
    var settings = new Settings ("io.elementary.settings-daemon.housekeeping");
    var page = new HouseKeepingPanel ();
    var checks = all (page.child, typeof (Gtk.CheckButton));
    var age = (Gtk.SpinButton) all (page.child, typeof (Gtk.SpinButton))[0];
    assert_cmpstr (page.status, EQ, "Disabled");
    assert_false (age.sensitive);
    assert_true (page.description.contains ("after 30 days"));
    assert_true (shows (page.child, "Days"));

    ((Gtk.CheckButton) checks[0]).active = true;
    assert_true (settings.get_boolean ("cleanup-downloads-folder"));
    assert_cmpstr (page.status, EQ, "Partially Enabled");
    assert_true (age.sensitive);

    foreach (unowned var check in checks.data) {
        ((Gtk.CheckButton) check).active = true;
    }
    assert_true (settings.get_boolean ("cleanup-temp-folder"));
    assert_true (settings.get_boolean ("cleanup-screenshots-folder"));
    assert_true (settings.get_boolean ("cleanup-trash-folder"));
    assert_cmpstr (page.status, EQ, "Enabled");

    age.value = 1;
    assert_cmpint (settings.get_int ("old-files-age"), EQ, 1);
    assert_true (page.description.contains ("after 1 day to"));
    assert_true (shows (page.child, "Day"));

    button (page, "Open Trash…").clicked ();
    wait_for (() => contents_of (root + "/opened").contains ("trash:"), "the trash to be opened");
}

/* --- Remote control, location and app access --- */

private void remote_control_lists_and_forgets_apps () {
    Fake.forget_all ();
    Fake.remember ("remote-desktop", "one", "{'org.example.Viewer': ['yes']}");
    Fake.remember ("oculus-remote-desktop-always", "two", "{'org.example.Viewer': ['yes']}");
    Fake.remember ("screencast", "three", "{'org.example.Gone': ['yes']}");
    var settings = new Settings ("com.oculusdesktop.portals.remote-desktop");

    var page = new RemoteControlPanel ();
    var window = show (page);
    assert_cmpstr (page.status, EQ, "Apps can ask to control this computer");
    wait_for (() => shows (page, "Viewer") && shows (page, "org.example.Gone"), "the apps");
    var lists = all (page.child, typeof (Gtk.ListBox));
    // One row for an app, however many choices were remembered
    assert_cmpuint (all (lists[0], typeof (Gtk.Button)).length, EQ, 1);
    assert_true (shows (lists[0], "Viewer"));
    assert_true (shows (lists[1], "org.example.Gone"));

    page.status_switch.active = false;
    assert_false (settings.get_boolean ("remote-desktop-enabled"));
    assert_cmpstr (page.status, EQ, "Apps cannot control this computer");

    Fake.clear_calls ();
    button (lists[0], "Remove").clicked ();
    assert_cmpuint (Fake.made ("Delete ").length, EQ, 2);
    assert_true (shows (lists[0], "No apps can control this computer without asking"));

    // A change made elsewhere shows up
    Fake.remember ("oculus-screencast-always", "four", "{'org.example.Viewer': ['yes']}");
    Fake.emit ("/org/freedesktop/impl/portal/PermissionStore", "org.freedesktop.impl.portal.PermissionStore",
               "Changed", "('oculus-screencast-always', 'four', false, <byte 0>, @a{sas} {})");
    wait_for (() => shows (lists[1], "Viewer"), "the new choice");
    Fake.remember ("remote-desktop", "five", "{'org.example.Gone': ['yes']}");
    Fake.emit ("/org/freedesktop/impl/portal/PermissionStore", "org.freedesktop.impl.portal.PermissionStore",
               "Changed", "('remote-desktop', 'five', false, <byte 0>, @a{sas} {})");
    wait_for (() => shows (lists[0], "org.example.Gone"), "the new control choice");

    Fake.fail ("Delete", "read only");
    Test.expect_message (LOG_DOMAIN, LogLevelFlags.LEVEL_WARNING, "*Could not remove access*");
    button (lists[0], "Remove").clicked ();
    Test.assert_expected_messages ();
    assert_true (shows (lists[0], "org.example.Gone"));
    Fake.succeed ("Delete");
    window.destroy ();
}

private void location_lists_installed_apps_and_saves_the_choice () {
    Fake.forget_all ();
    Fake.remember ("location", "location",
                   "{'org.example.Viewer': ['EXACT', '12'], 'org.example.Gone': ['EXACT', '13']}");
    var settings = new Settings ("org.gnome.system.location");
    settings.set_boolean ("enabled", false);

    var page = new LocationPanel ();
    var window = show (page);
    var stack = (Gtk.Stack) all (page.child, typeof (Gtk.Stack))[0];
    assert_cmpstr (page.status, EQ, "Disabled");
    assert_cmpstr (stack.visible_child_name, EQ, "disabled");
    page.status_switch.active = true;
    assert_true (settings.get_boolean ("enabled"));
    assert_cmpstr (page.status, EQ, "Enabled");
    assert_cmpstr (stack.visible_child_name, EQ, "enabled");

    // Only apps that are still installed
    wait_for (() => shows (page, "Viewer"), "the app");
    assert_cmpuint (all (page.child, typeof (AppRow)).length, EQ, 1);
    var app = (Gtk.ListBoxRow) all (page.child, typeof (AppRow))[0];
    var toggle = (Gtk.Switch) all (app, typeof (Gtk.Switch))[0];
    assert_true (toggle.active);

    Fake.clear_calls ();
    var list = (Gtk.ListBox) app.get_parent ();
    list.row_activated (app);
    assert_false (toggle.active);
    assert_cmpstr (Fake.made ("SetPermission")[0], EQ,
                   "SetPermission ('location', true, 'location', 'org.example.Viewer', ['NONE', '12'])");
    toggle.active = true;
    assert_true (Fake.made ("SetPermission")[1].has_suffix ("['EXACT', '12'])"));

    Fake.remember ("location", "location", "{'org.example.Viewer': ['NONE', '14']}");
    Fake.emit ("/org/freedesktop/impl/portal/PermissionStore", "org.freedesktop.impl.portal.PermissionStore",
               "Changed", "('location', 'location', false, <byte 0>, @a{sas} {})");
    wait_for (() => {
        var rows = all (page.child, typeof (AppRow));
        return rows.length == 1 && !((Gtk.Switch) all (rows[0], typeof (Gtk.Switch))[0]).active;
    }, "the changed choice");
    window.destroy ();
}

private const string GRANTS =
    "[{\"app\": \"org.example.Vpn\", \"policy\": \"p1\", \"computer\": true, \"app-name\": \"Vpn\", " +
    "\"name\": \"\", \"description\": \"\", \"time\": 1700000000, \"capabilities\": [" +
    "{\"id\": \"CAP_SYS_ADMIN\", \"words\": \"w\"}, {\"id\": \"CAP_SETUID\", \"words\": \"w\"}, " +
    "{\"id\": \"CAP_DAC_OVERRIDE\", \"words\": \"w\"}, {\"id\": \"CAP_DAC_READ_SEARCH\", \"words\": \"w\"}, " +
    "{\"id\": \"CAP_CHOWN\", \"words\": \"w\"}, {\"id\": \"CAP_FOWNER\", \"words\": \"w\"}, " +
    "{\"id\": \"CAP_NET_ADMIN\", \"words\": \"w\"}, {\"id\": \"CAP_NET_BIND_SERVICE\", \"words\": \"w\"}, " +
    "{\"id\": \"CAP_KILL\", \"words\": \"Stop programs\"}]}, " +
    "{\"app\": \"org.example.Sync\", \"policy\": \"p2\", \"computer\": false, \"app-name\": \"Sync\", " +
    "\"name\": \"sync.service\", \"description\": \"Keeps files\", \"time\": 0, \"capabilities\": []}]";

private void app_access_describes_and_removes_grants () {
    Fake.reply ("ListGrants", "('%s',)".printf (GRANTS.replace ("\\", "\\\\").replace ("'", "\\'")));
    var page = new AppAccessPanel ();
    var window = show (page);
    wait_for (() => shows (page, "Vpn") && shows (page, "Sync"), "the grants");

    assert_true (shows (page, "• Do anything an administrator can (CAP_SYS_ADMIN)"));
    assert_true (shows (page, "• Act as any account, including the administrator (CAP_SETUID)"));
    assert_true (shows (page, "• Change files in its folders, whoever they belong to (CAP_DAC_OVERRIDE)"));
    assert_true (shows (page, "• Read files in its folders, whoever they belong to (CAP_DAC_READ_SEARCH)"));
    assert_true (shows (page, "• Change who owns files in its folders (CAP_CHOWN)"));
    assert_true (shows (page, "• Change the permissions of files in its folders (CAP_FOWNER)"));
    assert_true (shows (page, "• Change how the computer connects to networks (CAP_NET_ADMIN)"));
    assert_true (shows (page, "• Offer services on the network (CAP_NET_BIND_SERVICE)"));
    // A capability the page does not know keeps the service's words
    assert_true (shows (page, "• Stop programs (CAP_KILL)"));
    assert_true (shows (page, "The app says: sync.service. Keeps files"));
    var date = new DateTime.from_unix_local (1700000000).format ("%x");
    assert_true (shows (page, "Allowed by you on %s".printf (date)));

    Fake.clear_calls ();
    Fake.reply ("ListGrants", "('[]',)");
    var remove = button (page, "Remove for Everyone…");
    remove.clicked ();
    assert_false (remove.sensitive);
    wait_for (() => shows (page, "No apps keep any access"), "the list to empty");
    assert_cmpstr (Fake.made ("RevokeGrant")[0], EQ, "RevokeGrant ('org.example.Vpn', 'p1')");

    // Turned down at the password prompt: the grant stays listed
    Fake.reply ("ListGrants", "('%s',)".printf (GRANTS));
    window.destroy ();
    page = new AppAccessPanel ();
    window = show (page);
    wait_for (() => shows (page, "Sync"), "the grants again");
    Fake.fail ("RevokeGrant", "denied");
    Test.expect_message (LOG_DOMAIN, LogLevelFlags.LEVEL_WARNING, "*Could not remove access of org.example.Sync*");
    Fake.clear_calls ();
    button (page, "Remove").clicked ();
    wait_for (() => Fake.made ("ListGrants").length > 0, "the list to be read again");
    settle ();
    Test.assert_expected_messages ();
    assert_true (shows (page, "Sync"));
    Fake.succeed ("RevokeGrant");

    Fake.fail ("ListGrants", "gone");
    Test.expect_message (LOG_DOMAIN, LogLevelFlags.LEVEL_WARNING, "*Could not list what apps keep*");
    window.destroy ();
    page = new AppAccessPanel ();
    window = show (page);
    settle ();
    Test.assert_expected_messages ();
    assert_true (shows (page, "No apps keep any access"));
    window.destroy ();

    // What the system does for an app is in the system's words, not put in the app's mouth
    Fake.succeed ("ListGrants");
    Fake.reply ("ListGrants", "('%s',)".printf (
        "[{\"app\": \"a.b.C\", \"policy\": \"feature:verify-user\", \"computer\": false, \"system\": true, " +
        "\"app-name\": \"Vault\", \"name\": \"Confirm\", \"description\": \"Asks you.\", \"time\": 0, " +
        "\"capabilities\": []}]"));
    page = new AppAccessPanel ();
    window = show (page);
    wait_for (() => shows (page, "Confirm. Asks you."), "the system's words");
    window.destroy ();
}

/* --- Game protection --- */

// pkexec, standing in for the helper it would run
private const string PKEXEC = """#!/bin/sh
echo "$@" >> "$TEST_ROOT/pkexec.log"
case "$(cat "$TEST_ROOT/$2.answer")" in
    cancel) exit 126 ;;
    fail*) echo "no boot entries" >&2; exit 1 ;;
    *) cat "$TEST_ROOT/$2.answer" ;;
esac
""";

private void answer (string argument, string what) {
    put (root + "/" + argument + ".answer", what);
}

private string check_text (GameProtectionPanel page, string title) {
    return ((Adw.ActionRow) row (page, title)).subtitle;
}

private void game_protection_reports_the_firmware () {
    answer ("status", "{\"state\": \"off\"}");
    GameProtectionPanel.system_root = root + "/bare";
    var page = new GameProtectionPanel ();
    assert_cmpstr (check_text (page, "Secure Boot"), EQ, "Turn it on in the firmware settings, with keys from the system, not your own");
    assert_cmpstr (check_text (page, "Security chip (TPM 2.0)"), EQ, "Turn it on in the firmware settings");
    assert_cmpstr (check_text (page, "Device memory protection (IOMMU)"), EQ, "Turn it on in the firmware settings");

    var full = root + "/full";
    put (full + "/sys/firmware/efi/efivars/SecureBoot-test", "\x06\x01");
    put (full + "/dev/tpmrm0", "");
    put (full + "/sys/kernel/iommu_groups/0", "");
    GameProtectionPanel.system_root = full;
    page = new GameProtectionPanel ();
    assert_cmpstr (check_text (page, "Secure Boot"), EQ, "On");
    assert_cmpstr (check_text (page, "Security chip (TPM 2.0)"), EQ, "On");
    assert_cmpstr (check_text (page, "Device memory protection (IOMMU)"), EQ, "On");

    // UEFI that does not say whether Secure Boot is on
    DirUtils.create_with_parents (root + "/quiet/sys/firmware/efi/efivars", 0700);
    GameProtectionPanel.system_root = root + "/quiet";
    page = new GameProtectionPanel ();
    assert_cmpstr (check_text (page, "Secure Boot"), EQ, "Can't tell");
    DirUtils.create_with_parents (root + "/closed/sys/firmware/efi", 0700);
    GameProtectionPanel.system_root = root + "/closed";
    page = new GameProtectionPanel ();
    assert_cmpstr (check_text (page, "Secure Boot"), EQ, "Can't tell");
    settle ();
    GameProtectionPanel.system_root = root + "/bare";
}

private void game_protection_switches_through_the_helper () {
    string[,] states = { { "on", "On" }, { "pending-on", "On after restart" },
                         { "pending-off", "Off after restart" }, { "off", "Off" } };
    for (int i = 0; i < states.length[0]; i++) {
        answer ("status", "{\"state\": \"%s\"}".printf (states[i, 0]));
        var shown = new GameProtectionPanel ();
        var expected = states[i, 1];
        wait_for (() => shown.status == expected, expected);
        assert_true (shown.status_switch.active == (states[i, 0] == "on" || states[i, 0] == "pending-on"));
        assert_true (banner (shown, "Restart Now").revealed == states[i, 0].has_prefix ("pending"));
    }

    var page = new GameProtectionPanel ();
    wait_for (() => page.status == "Off", "the first state");
    FileUtils.unlink (root + "/pkexec.log");
    answer ("on", "{\"state\": \"pending-on\"}");
    page.status_switch.active = true;
    wait_for (() => page.status == "On after restart" && page.status_switch.sensitive, "the change");
    assert_cmpstr (contents_of (root + "/pkexec.log"), EQ, "/usr/libexec/oculus-game-protection on\n");

    Fake.clear_calls ();
    banner (page, "Restart Now").button_clicked ();
    assert_cmpstr (Fake.made ("Reboot")[0], EQ, "Reboot (true,)");
    var error_banner = banner (page, "Dismiss");
    Fake.fail ("Reboot", "not now");
    banner (page, "Restart Now").button_clicked ();
    assert_true (error_banner.revealed && error_banner.title.contains ("not now"));
    Fake.succeed ("Reboot");
    error_banner.button_clicked ();
    assert_false (error_banner.revealed);

    // Failing to turn it off leaves what the helper says is true, and why
    answer ("off", "fail");
    answer ("status", "{\"state\": \"on\"}");
    page.status_switch.active = false;
    wait_for (() => page.status == "On" && page.status_switch.sensitive, "the failure");
    assert_true (page.status_switch.active);
    assert_true (error_banner.revealed);
    assert_cmpstr (error_banner.title, EQ, "no boot entries");

    // Dismissing the password prompt is not an error
    error_banner.button_clicked ();
    answer ("off", "cancel");
    FileUtils.unlink (root + "/pkexec.log");
    page.status_switch.active = false;
    wait_for (() => contents_of (root + "/pkexec.log").contains ("status") && page.status_switch.sensitive, "the refresh");
    wait_for (() => page.status_switch.active, "the switch to go back");
    assert_false (error_banner.revealed);

    answer ("status", "fail");
    var broken = new GameProtectionPanel ();
    wait_for (() => broken.status == "Can't tell", "the unreadable state");
    assert_false (broken.status_switch.sensitive);
    assert_false (broken.status_switch.active);
    answer ("status", "{\"state\": \"off\"}");
}

/* --- History --- */

private string event (string kind, string url, string title, string source, string app, string app_name, int64 time) {
    return ("{'kind': <'%s'>, 'url': <'%s'>, 'title': <'%s'>, 'source': <'%s'>, 'app': <'%s'>, " +
            "'app-name': <'%s'>, 'time': <int64 %s>}").printf (kind, url, title, source, app, app_name, time.to_string ());
}

private Gtk.Switch app_switch (TrackPanel page, string name) {
    var listed5 = all (page, typeof (Gtk.Label));
    foreach (unowned var each in listed5.data) {
        var label = (Gtk.Label) each;
        if (label.label == name && label.mnemonic_widget is Gtk.Switch) {
            return (Gtk.Switch) label.mnemonic_widget;
        }
    }
    error ("No switch for %s", name);
}

private void history_shows_what_was_recorded () {
    var privacy = new Settings ("org.gnome.desktop.privacy");
    privacy.set_boolean ("remember-recent-files", true);
    var now = new DateTime.now_local ();
    var noon = new DateTime.local (now.get_year (), now.get_month (), now.get_day_of_month (), 12, 0, 0);
    Fake.reply ("GetState", "(true, false)");
    Fake.reply ("GetExcluded", "(['org.example.Viewer', 'unknown.app'],)");
    Fake.reply ("GetEvents", "([%s, %s, %s, %s, %s],)".printf (
        event ("video", "https://example.org/v", "A film", "example.org", "web", "Browser", noon.to_unix ()),
        event ("application", "application://org.example.Viewer.desktop", "Viewer app", "", "shell", "",
               noon.to_unix ()),
        event ("webpage", "https://example.org/p", "", "", "web", "Browser", noon.add_days (-1).to_unix ()),
        event ("folder", "file:///nowhere", "Folder", "", "files", "Files", noon.add_days (-9).to_unix ()),
        event ("document", "file:///nowhere/a", "Notes", "", "files", "Files", noon.add_days (-9).to_unix ())
    ));

    var page = new TrackPanel ();
    var window = show (page);
    wait_for (() => shows (page, "A film"), "the history");
    assert_cmpstr (page.status, EQ, "Enabled");
    assert_true (shows (page, "Today"));
    assert_true (shows (page, "Yesterday"));
    assert_true (shows (page, "example.org · Browser"));
    assert_true (shows (page, "Opened"));
    // A page without a title is shown by its address
    assert_true (shows (page, "https://example.org/p"));
    assert_true (app_switch (page, "Browser").active);
    assert_true (app_switch (page, "shell").active);
    assert_false (app_switch (page, "Viewer").active);
    assert_false (app_switch (page, "unknown.app").active);

    // Opening an entry opens its address; an app's entry does nothing
    var history = (Gtk.ListBox) all (page.child, typeof (Gtk.ListBox))[0];
    var film = history.get_row_at_index (1);
    assert_true (film.activatable);
    assert_false (history.get_row_at_index (2).activatable);
    history.row_activated (film);
    wait_for (() => contents_of (root + "/opened").contains ("https://example.org/v"), "the address to open");

    Fake.clear_calls ();
    app_switch (page, "Browser").active = false;
    wait_for (() => Fake.made ("SetExcluded").length == 1, "the app to be left out");
    assert_cmpstr (Fake.made ("SetExcluded")[0], EQ,
                   "SetExcluded (['org.example.Viewer', 'unknown.app', 'web'],)");
    app_switch (page, "unknown.app").active = true;
    wait_for (() => Fake.made ("SetExcluded").length == 2, "the app to be recorded again");
    assert_cmpstr (Fake.made ("SetExcluded")[1], EQ, "SetExcluded (['org.example.Viewer'],)");

    Fake.fail ("SetExcluded", "busy");
    Test.expect_message (LOG_DOMAIN, LogLevelFlags.LEVEL_WARNING, "*Could not change which apps are recorded*");
    Fake.clear_calls ();
    app_switch (page, "Files").active = false;
    wait_for (() => Fake.made ("GetEvents").length > 0, "the page to be read again");
    settle ();
    Test.assert_expected_messages ();
    assert_true (app_switch (page, "Files").active);
    Fake.succeed ("SetExcluded");

    Fake.reply ("GetState", "(false, false)");
    page.status_switch.active = false;
    assert_false (privacy.get_boolean ("remember-recent-files"));
    assert_false (privacy.get_boolean ("remember-app-usage"));
    assert_cmpstr (page.status, EQ, "Disabled");

    // Off and empty
    Fake.reply ("GetEvents", "(@aa{sv} [],)");
    Fake.emit ("/com/oculusdesktop/Activity1", "com.oculusdesktop.Activity1", "Changed", null);
    wait_for (() => shows (page, "History Is Disabled"), "the empty page");
    // On again with nothing recorded yet
    Fake.reply ("GetState", "(true, false)");
    Fake.emit ("/com/oculusdesktop/Activity1", "com.oculusdesktop.Activity1", "Changed", null);
    wait_for (() => shows (page, "Nothing has been recorded yet."), "the empty history");
    window.destroy ();
}

private void history_managed_by_a_parent_cannot_be_changed () {
    var privacy = new Settings ("org.gnome.desktop.privacy");
    privacy.set_boolean ("remember-recent-files", true);
    Fake.reply ("GetState", "(true, true)");
    Fake.reply ("GetExcluded", "(@as [],)");
    Fake.reply ("GetEvents", "([%s],)".printf (
        event ("video", "https://example.org/v", "A film", "", "web", "Browser", 1000000)));
    var page = new TrackPanel ();
    var window = show (page);
    wait_for (() => shows (page, "A film"), "the history");
    assert_cmpstr (page.status, EQ, "Enabled by your parent");
    assert_false (page.status_switch.sensitive);
    assert_false (button (page, "Clear History…").sensitive);
    assert_false (app_switch (page, "Browser").sensitive);

    Fake.reply ("GetState", "(false, true)");
    Fake.emit ("/com/oculusdesktop/Activity1", "com.oculusdesktop.Activity1", "Changed", null);
    wait_for (() => page.status == "Turned off by your parent", "the parent turning it off");
    // What was recorded before stays visible, and the computer's own setting is left alone
    assert_true (shows (page, "A film"));
    assert_true (privacy.get_boolean ("remember-recent-files"));

    Fake.fail ("GetState", "database is locked");
    Fake.emit ("/com/oculusdesktop/Activity1", "com.oculusdesktop.Activity1", "Changed", null);
    wait_for (() => shows (page, "History Can't Be Read"), "the error page");
    assert_true (shows (page, "database is locked"));
    Fake.succeed ("GetState");
    window.destroy ();
}

private Widgets.ClearUsageDialog? open_clear_dialog () {
    var toplevels = Gtk.Window.get_toplevels ();
    for (uint i = 0; i < toplevels.get_n_items (); i++) {
        var window = toplevels.get_item (i) as Widgets.ClearUsageDialog;
        if (window != null && window.visible) {
            return window;
        }
    }
    return null;
}

// Picks a period in the dialog, confirms, and returns the times the service was asked to clear
private void clear (TrackPanel page, string? choice, out int64 from, out int64 to, int days_back = 0) {
    button (page, "Clear History…").clicked ();
    var dialog = open_clear_dialog ();
    assert_nonnull (dialog);
    var listed6 = all (dialog, typeof (Gtk.CheckButton));
    foreach (unowned var each in listed6.data) {
        if (((Gtk.CheckButton) each).label == choice) {
            ((Gtk.CheckButton) each).active = true;
        }
    }
    if (days_back > 0) {
        var picker = (Granite.DatePicker) all (dialog, typeof (Granite.DatePicker))[0];
        picker.date = new DateTime.now_local ().add_days (-days_back);
    }
    Fake.clear_calls ();
    dialog.response (Gtk.ResponseType.APPLY);
    wait_for (() => Fake.made ("Clear").length == 1, "the history to be cleared");
    var call = Fake.made ("Clear")[0];
    try {
        var times = Variant.parse (new VariantType ("(xx)"), call.substring ("Clear ".length));
        from = times.get_child_value (0).get_int64 ();
        to = times.get_child_value (1).get_int64 ();
    } catch (VariantParseError e) {
        error ("%s: %s", call, e.message);
    }
    wait_for (() => open_clear_dialog () == null, "the dialog to close");
}

private void clearing_history_covers_the_chosen_time () {
    Fake.reply ("GetState", "(true, false)");
    Fake.reply ("GetEvents", "(@aa{sv} [],)");
    var page = new TrackPanel ();
    var window = show (page);
    wait_for (() => button (page, "Clear History…").sensitive, "the service");
    settle ();

    int64 from, to;
    var now = new DateTime.now_utc ().to_unix ();
    string?[] choices = { null, "The past day", "The past week" };
    int64[] spans = { 3600, 86400, 7 * 86400 };
    for (int i = 0; i < choices.length; i++) {
        clear (page, choices[i], out from, out to);
        assert_cmpint ((int) (now - spans[i] - from).abs (), LE, 30);
        assert_true (to == int64.MAX);
    }

    clear (page, "All time", out from, out to);
    assert_true (from == 0 && to == int64.MAX);

    // Whole days, from the start of the first to the end of the last
    clear (page, "From:", out from, out to, 3);
    var today = new DateTime.now_local ();
    var midnight = new DateTime.local (today.get_year (), today.get_month (), today.get_day_of_month (), 0, 0, 0);
    assert_true (from == midnight.add_days (-3).to_unix ());
    assert_true (to == midnight.add_days (1).to_unix ());

    // Cancelling clears nothing
    button (page, "Clear History…").clicked ();
    Fake.clear_calls ();
    open_clear_dialog ().response (Gtk.ResponseType.CANCEL);
    settle ();
    assert_cmpuint (Fake.made ("Clear").length, EQ, 0);
    assert_null (open_clear_dialog ());

    Fake.fail ("Clear", "busy");
    Test.expect_message (LOG_DOMAIN, LogLevelFlags.LEVEL_WARNING, "*Could not clear the history*");
    button (page, "Clear History…").clicked ();
    open_clear_dialog ().response (Gtk.ResponseType.APPLY);
    settle ();
    Test.assert_expected_messages ();
    Fake.succeed ("Clear");
    window.destroy ();
}

/* --- Firewall --- */

private void firewall_replies () {
    Fake.reply ("Get", "(<'RUNNING'>,)");
    Fake.reply ("getDefaultZone", "('home',)");
    Fake.reply ("getZones", "(['home', 'public', 'tailscale'],)");
    Fake.reply ("getActiveZones", "({'home': {'interfaces': ['eth0', 'tailscale0']}},)");
    Fake.reply ("getPorts", "([['8080', 'tcp']],)");
    Fake.reply ("getServices", "(['ssh'],)");
    Fake.reply ("getRichRules",
        "(['rule family=\"ipv4\" source address=\"100.64.0.0/10\" port port=\"1000-2000\" protocol=\"udp\" drop', " +
        "'rule priority=\"5\" family=\"ipv6\" source address=\"fe80::2\" port port=\"25\" protocol=\"tcp\" reject'],)");
    Fake.reply ("getPolicyNames", "(@as [],)");
    Fake.reply ("getPolicies", "(['forward'],)");
    Fake.reply ("getPolicySettings",
        "({'short': <'Forwarding'>, 'target': <'ACCEPT'>, 'ingress_zones': <['home']>, 'egress_zones': <['ANY']>},)");
    Fake.reply ("getZoneSettings2", "(@a{sv} {},)");
    Fake.reply ("listServices", "(['http', 'ssh'],)");
    Fake.reply ("queryPanicMode", "(false,)");
    Fake.reply ("getLogDenied", "('off',)");
    Fake.reply ("getZoneByName", "(objectpath '/org/fedoraproject/FirewallD1/config/zone/3',)");
    Fake.reply ("getSettings2", "({'target': <'default'>},)");
}

private void authorize (bool allowed) {
    Fake.reply ("CheckAuthorization", "((%s, false, @a{ss} {}),)".printf (allowed.to_string ()));
}

// Waits until a change has been sent and the page has been rebuilt after it
private void rebuilt (FirewallPanel page, string method) {
    wait_for (() => Fake.made (method).length > 0, method);
    wait_for (() => Fake.made ("getLogDenied").length > 0 && page.status_switch.sensitive, "the page after " + method);
    settle ();
}

private FirewallPanel unlocked_firewall (out Gtk.Window window) {
    var page = new FirewallPanel ();
    window = show (page);
    authorize (true);
    button (page, "Unlock").clicked ();
    wait_for (() => find_row (page, "eth0") != null && page.status_switch.sensitive, "the firewall page");
    return page;
}

private void firewall_stays_locked_without_permission () {
    firewall_replies ();
    authorize (false);
    var page = new FirewallPanel ();
    var window = show (page);
    assert_false (page.status_switch.sensitive);
    var unlock = button (page, "Unlock");
    Test.expect_message (LOG_DOMAIN, LogLevelFlags.LEVEL_CRITICAL, "*");
    Fake.clear_calls ();
    unlock.clicked ();
    var error_banner = banner (page, "Dismiss");
    wait_for (() => error_banner.revealed, "the refusal");
    Test.assert_expected_messages ();
    assert_true (error_banner.title.has_prefix ("Couldn't unlock the firewall settings"));
    assert_true (unlock.sensitive);
    assert_false (page.status_switch.sensitive);
    assert_cmpuint (Fake.made ("getDefaultZone").length, EQ, 0);
    error_banner.button_clicked ();
    assert_false (error_banner.revealed);
    window.destroy ();
}

private void firewall_that_is_stopped_can_be_started () {
    firewall_replies ();
    Fake.reply ("Get", "(<'FAILED'>,)");
    authorize (true);
    var page = new FirewallPanel ();
    var window = show (page);
    button (page, "Unlock").clicked ();
    var stopped = banner (page, "Start");
    wait_for (() => stopped.revealed, "the stopped banner");
    assert_cmpstr (page.status, EQ, "Disabled");

    Fake.reply ("Get", "(<'RUNNING'>,)");
    Fake.clear_calls ();
    stopped.button_clicked ();
    rebuilt (page, "StartUnit");
    assert_false (stopped.revealed);
    assert_cmpstr (page.status, EQ, "Enabled");

    Fake.clear_calls ();
    page.status_switch.active = false;
    assert_cmpuint (Fake.made ("StopUnit").length, EQ, 1);
    assert_true (stopped.revealed);
    window.destroy ();
}

private void firewall_shows_and_changes_the_protection () {
    firewall_replies ();
    Gtk.Window window;
    var page = unlocked_firewall (out window);
    var zone = (Adw.ComboRow) row (page, "Default Protection");
    assert_cmpuint (zone.selected, EQ, 0);
    assert_null (find_row (page, "tailscale0"));
    assert_cmpstr (((Adw.ActionRow) row (page, "forward")).subtitle, EQ, "home → ANY · ACCEPT");

    assert_cmpstr (((Adw.ActionRow) row (page, "Block incoming UDP ports 1000–2000 from your tailnet")).subtitle,
                   EQ, "home · IPv4");
    assert_cmpstr (((Adw.ActionRow) row (page, "Reject incoming TCP port 25 from fe80::2")).subtitle,
                   EQ, "home · IPv6 · Priority 5");
    assert_nonnull (find_row (page, "Allow incoming TCP port 8080"));
    assert_nonnull (find_row (page, "ssh"));

    Fake.clear_calls ();
    ((Adw.SwitchRow) row (page, "Block All Traffic")).active = true;
    assert_cmpuint (Fake.made ("enablePanicMode").length, EQ, 1);
    ((Adw.SwitchRow) row (page, "Log Blocked Connections")).active = true;
    assert_cmpstr (Fake.made ("setLogDenied")[0], EQ, "setLogDenied ('all',)");

    Fake.clear_calls ();
    zone.selected = 1;
    rebuilt (page, "setDefaultZone");
    assert_cmpstr (Fake.made ("setDefaultZone")[0], EQ, "setDefaultZone ('public',)");

    Fake.clear_calls ();
    ((Adw.ComboRow) row (page, "eth0")).selected = 1;
    rebuilt (page, "changeZoneOfInterface");
    assert_cmpstr (Fake.made ("changeZoneOfInterface")[0], EQ, "changeZoneOfInterface ('public', 'eth0')");

    Fake.clear_calls ();
    ((Adw.SwitchRow) row (page, "Allow Connections From Your Tailnet")).active = true;
    rebuilt (page, "update2");
    assert_true (Fake.made ("update2")[0].contains ("<'ACCEPT'>"));

    Fake.clear_calls ();
    ((Adw.SwitchRow) row (page, "Share This Computer's Connection With Your Tailnet")).active = true;
    rebuilt (page, "addPolicy");
    assert_true (Fake.made ("addPolicy")[0].contains ("'oculus-tailscale-forward'"));

    Fake.clear_calls ();
    button (row (page, "ssh"), null).clicked ();
    rebuilt (page, "removeService");
    assert_cmpstr (Fake.made ("removeService")[0], EQ, "removeService ('home', 'ssh')");

    Fake.clear_calls ();
    var picker = (Adw.ComboRow) row (page, "Allow Another Service");
    // Only what is not allowed already is offered
    assert_cmpuint (picker.model.get_n_items (), EQ, 2);
    picker.selected = 1;
    rebuilt (page, "addService");
    assert_true (Fake.made ("addService")[0].has_prefix ("addService ('home', 'http'"));

    // What firewalld refuses is shown
    Fake.fail ("enablePanicMode", "NOT_AUTHORIZED");
    ((Adw.SwitchRow) row (page, "Block All Traffic")).active = false;
    Test.expect_message (LOG_DOMAIN, LogLevelFlags.LEVEL_WARNING, "*enablePanicMode failed*");
    ((Adw.SwitchRow) row (page, "Block All Traffic")).active = true;
    Test.assert_expected_messages ();
    var error_banner = banner (page, "Dismiss");
    assert_true (error_banner.revealed);
    assert_true (error_banner.title.contains ("NOT_AUTHORIZED"));
    Fake.succeed ("enablePanicMode");
    window.destroy ();
}

private Gtk.Switch? rule_switch (FirewallPanel page, string title) {
    var switches = all (row (page, title), typeof (Gtk.Switch));
    return switches.length > 0 ? (Gtk.Switch) switches[0] : null;
}

private void firewall_rules_are_turned_off_kept_and_deleted () {
    firewall_replies ();
    var settings = new Settings ("io.elementary.settings.security-privacy");
    settings.reset ("disabled-firewall-rules-v2");
    Gtk.Window window;
    var page = unlocked_firewall (out window);
    var title = "Allow incoming TCP port 8080";

    Fake.clear_calls ();
    Fake.reply ("getPorts", "(@aas [],)");
    rule_switch (page, title).active = false;
    rebuilt (page, "removePort");
    assert_cmpuint ((uint) settings.get_value ("disabled-firewall-rules-v2").n_children (), EQ, 1);
    // Still listed, switched off
    assert_false (rule_switch (page, title).active);

    Fake.clear_calls ();
    Fake.reply ("getPorts", "([['8080', 'tcp']],)");
    rule_switch (page, title).active = true;
    rebuilt (page, "addRichRule");
    assert_cmpstr (Fake.made ("addRichRule")[0].replace ("\\", ""), CompareOperator.EQ,
                   "addRichRule ('home', 'rule port port=\"8080\" protocol=\"tcp\" accept', 0)");
    assert_cmpuint ((uint) settings.get_value ("disabled-firewall-rules-v2").n_children (), EQ, 0);

    // Deleting a rule that is off only forgets it
    Fake.reply ("getPorts", "(@aas [],)");
    rule_switch (page, title).active = false;
    rebuilt (page, "removePort");
    Fake.clear_calls ();
    button (row (page, title), null).clicked ();
    wait_for (() => find_row (page, title) == null && page.status_switch.sensitive, "the rule to go");
    settle ();
    assert_cmpuint ((uint) settings.get_value ("disabled-firewall-rules-v2").n_children (), EQ, 0);
    assert_cmpuint (Fake.made ("removePort").length, EQ, 0);

    // Deleting a rule that is on takes it out of the firewall
    Fake.clear_calls ();
    button (row (page, "Reject incoming TCP port 25 from fe80::2"), null).clicked ();
    rebuilt (page, "removeRichRule");
    assert_true (Fake.made ("removeRichRule")[0].contains ("fe80::2"));
    window.destroy ();
}

private Adw.Dialog add_rule_dialog (FirewallPanel page, Gtk.Window window) {
    button (page, "Add Rule…").clicked ();
    Adw.Dialog? dialog = null;
    wait_for (() => {
        var toplevels = Gtk.Window.get_toplevels ();
        for (uint i = 0; i < toplevels.get_n_items (); i++) {
            var found = all ((Gtk.Widget) toplevels.get_item (i), typeof (Adw.Dialog));
            if (found.length > 0) {
                dialog = (Adw.Dialog) found[found.length - 1];
                return dialog.get_mapped ();
            }
        }
        return false;
    }, "the dialog");
    return dialog;
}

private void pick (Adw.Dialog dialog, string title, uint index) {
    ((Adw.ComboRow) row (dialog, title)).selected = index;
}

private void firewall_adds_the_rule_described () {
    firewall_replies ();
    Gtk.Window window;
    var page = unlocked_firewall (out window);
    const string PORTS = "Ports (for example 8080 or 8000-8100)";
    const string ADDRESS = "Address or network (for example 192.168.1.0/24)";

    var dialog = add_rule_dialog (page, window);
    Fake.clear_calls ();
    // Without a port there is nothing to add
    button (dialog, "Add Rule").clicked ();
    assert_true (row (dialog, PORTS).has_css_class (Granite.STYLE_CLASS_ERROR));
    assert_cmpuint (Fake.made ("add").length, EQ, 0);

    pick (dialog, "Action", 1);
    assert_cmpint ((int) ((Adw.SpinRow) row (dialog, "Priority")).value, EQ, -10);
    ((Adw.EntryRow) row (dialog, PORTS)).text = " 3000-3100 ";
    pick (dialog, "Protocol", 1);
    assert_false (row (dialog, ADDRESS).visible);
    pick (dialog, "From", 2);
    assert_true (row (dialog, ADDRESS).visible);
    ((Adw.EntryRow) row (dialog, ADDRESS)).text = " 192.168.1.0/24 ";
    button (dialog, "Add Rule").clicked ();
    rebuilt (page, "addRichRule");
    assert_cmpstr (Fake.made ("addRichRule")[0].replace ("\\", ""), CompareOperator.EQ,
        "addRichRule ('home', 'rule priority=\"-10\" family=\"ipv4\" source address=\"192.168.1.0/24\" " +
        "port port=\"3000-3100\" protocol=\"udp\" drop', 0)");

    // From the tailnet, for an hour, on another network
    dialog = add_rule_dialog (page, window);
    Fake.clear_calls ();
    ((Adw.EntryRow) row (dialog, PORTS)).text = "22";
    pick (dialog, "From", 1);
    pick (dialog, "Keep Open", 1);
    pick (dialog, "Network", 1);
    button (dialog, "Add Rule").clicked ();
    rebuilt (page, "addRichRule");
    var added = Fake.made ("addRichRule")[0];
    assert_true (added.has_prefix ("addRichRule ('public',"));
    assert_true (added.contains ("100.64.0.0/10"));
    assert_true (added.has_suffix (", 3600)"));
    assert_cmpuint (Fake.made ("runtimeToPermanent").length, EQ, 0);
    new Settings ("io.elementary.settings.security-privacy").reset ("temporary-firewall-rules");

    // A service is only ever allowed in, so the rest is set aside
    dialog = add_rule_dialog (page, window);
    Fake.clear_calls ();
    pick (dialog, "Action", 2);
    pick (dialog, "Applies To", 1);
    assert_false (row (dialog, PORTS).visible);
    assert_false (row (dialog, "Action").sensitive);
    assert_cmpuint (((Adw.ComboRow) row (dialog, "Action")).selected, EQ, 0);
    pick (dialog, "Keep Open", 2);
    button (dialog, "Add Rule").clicked ();
    rebuilt (page, "addService");
    assert_cmpstr (Fake.made ("addService")[0], EQ, "addService ('home', 'http', 86400)");
    new Settings ("io.elementary.settings.security-privacy").reset ("temporary-firewall-rules");

    dialog = add_rule_dialog (page, window);
    Fake.clear_calls ();
    button (dialog, "Cancel").clicked ();
    settle ();
    assert_cmpuint (Fake.made ("add").length, EQ, 0);
    window.destroy ();
}

/* --- The plug --- */

private void the_plug_opens_the_page_asked_for () {
    var plug = get_plug (Module.open (null, ModuleFlags.LAZY));
    assert_cmpstr (plug.code_name, EQ, "com.oculusdesktop.settings.security-privacy");
    var widget = (Gtk.Paned) plug.get_widget ();
    assert_true (plug.get_widget () == widget);
    var stack = (Gtk.Stack) widget.end_child;

    // Every page the settings URIs name exists
    foreach (var page in plug.supported_settings.values) {
        if (page != null) {
            plug.search_callback (page);
            assert_cmpstr (stack.visible_child_name, EQ, page);
        }
    }

    var loop = new MainLoop ();
    Gee.TreeMap<string, string>? results = null;
    plug.search.begin ("lock", (obj, res) => {
        results = plug.search.end (res);
        loop.quit ();
    });
    loop.run ();
    foreach (var entry in results.entries) {
        assert_nonnull (stack.get_child_by_name (entry.value));
        if (entry.key.contains ("→ Locking")) {
            assert_cmpstr (entry.value, EQ, "locking");
        }
    }
    plug.shown ();
    plug.hidden ();
    settle ();
}

private void set_up (void* fixture) {
    Fake.clear_calls ();
}

/* A case that stopped half way must not leave its windows to the next one */
private void tear_down (void* fixture) {
    foreach (unowned var window in Gtk.Window.list_toplevels ()) {
        ((Gtk.Window) window).destroy ();
    }
}

public static int main (string[] args) {
    var no_display = Environment.get_variable ("DISPLAY") == null
        && Environment.get_variable ("WAYLAND_DISPLAY") == null;
    if (no_display || Environment.find_program_in_path ("dbus-daemon") == null) {
        return 77;
    }

    try {
        root = DirUtils.make_tmp ("security-privacy-XXXXXX");
    } catch (Error e) {
        error ("%s", e.message);
    }
    Environment.set_variable ("TEST_ROOT", root, true);
    Environment.set_variable ("HOME", root, true);
    Environment.set_variable ("XDG_DATA_HOME", root + "/data", true);
    Environment.set_variable ("XDG_DATA_DIRS", "/usr/share", true);
    Environment.set_variable ("XDG_CONFIG_HOME", root + "/config", true);
    Environment.set_variable ("XDG_CACHE_HOME", root + "/cache", true);
    Environment.set_variable ("PATH", root + "/bin:" + Environment.get_variable ("PATH"), true);
    Environment.set_variable ("GDK_DEBUG", "no-portals", true);

    put (root + "/bin/pkexec", PKEXEC);
    put (root + "/bin/open", "#!/bin/sh\necho \"$@\" >> \"$TEST_ROOT/opened\"\n");
    FileUtils.chmod (root + "/bin/pkexec", 0700);
    FileUtils.chmod (root + "/bin/open", 0700);
    put (root + "/data/applications/org.example.Viewer.desktop",
           "[Desktop Entry]\nType=Application\nName=Viewer\nComment=Looks at things\nExec=true\nIcon=folder\n");
    put (root + "/data/applications/opener.desktop",
           "[Desktop Entry]\nType=Application\nName=Opener\nExec=open %u\nNoDisplay=true\n" +
           "MimeType=x-scheme-handler/trash;x-scheme-handler/https;\n");
    put (root + "/config/mimeapps.list",
           "[Default Applications]\nx-scheme-handler/trash=opener.desktop\nx-scheme-handler/https=opener.desktop\n");

    // The private bus must be in place before GTK looks for one; it takes the display with it, so keep that
    var display = Environment.get_variable ("DISPLAY");
    var wayland = Environment.get_variable ("WAYLAND_DISPLAY");
    var test_bus = new TestDBus (TestDBusFlags.NONE);
    test_bus.up ();
    Environment.set_variable ("DBUS_SYSTEM_BUS_ADDRESS", test_bus.get_bus_address (), true);
    if (display != null) {
        Environment.set_variable ("DISPLAY", display, true);
    }
    if (wayland != null) {
        Environment.set_variable ("WAYLAND_DISPLAY", wayland, true);
    }

    if (!Gtk.init_check ()) {
        test_bus.stop ();
        return 77;
    }

    Test.init (ref args);
    // Granite itself warns about a deprecated GTK setting
    Log.set_always_fatal (LogLevelFlags.LEVEL_ERROR | LogLevelFlags.LEVEL_CRITICAL);
    Adw.init ();
    Fake.start (test_bus.get_bus_address ());
    DBusConnection session_bus, system_bus;
    try {
        // Held so that they stay the program's buses; losing the private bus at the end must not end the process
        session_bus = Bus.get_sync (BusType.SESSION);
        system_bus = Bus.get_sync (BusType.SYSTEM);
    } catch (Error e) {
        error ("%s", e.message);
    }
    session_bus.exit_on_close = false;
    system_bus.exit_on_close = false;
    GameProtectionPanel.system_root = root + "/bare";

    var pages_suite = new TestSuite ("pages");
    var game_protection_suite = new TestSuite ("game-protection");
    var history_suite = new TestSuite ("history");
    var firewall_suite = new TestSuite ("firewall");
    pages_suite.add (new TestCase ("locking", set_up, (fixture) => locking_switches_are_the_settings (), tear_down));
    pages_suite.add (new TestCase ("housekeeping", set_up, (fixture) => housekeeping_says_how_much_is_cleaned (), tear_down));
    pages_suite.add (new TestCase ("remote-control", set_up, (fixture) => remote_control_lists_and_forgets_apps (), tear_down));
    pages_suite.add (new TestCase ("location", set_up, (fixture) => location_lists_installed_apps_and_saves_the_choice (), tear_down));
    pages_suite.add (new TestCase ("app-access", set_up, (fixture) => app_access_describes_and_removes_grants (), tear_down));
    game_protection_suite.add (new TestCase ("firmware", set_up, (fixture) => game_protection_reports_the_firmware (), tear_down));
    game_protection_suite.add (new TestCase ("switch", set_up, (fixture) => game_protection_switches_through_the_helper (), tear_down));
    history_suite.add (new TestCase ("shown", set_up, (fixture) => history_shows_what_was_recorded (), tear_down));
    history_suite.add (new TestCase ("managed", set_up, (fixture) => history_managed_by_a_parent_cannot_be_changed (), tear_down));
    history_suite.add (new TestCase ("clear", set_up, (fixture) => clearing_history_covers_the_chosen_time (), tear_down));
    firewall_suite.add (new TestCase ("locked", set_up, (fixture) => firewall_stays_locked_without_permission (), tear_down));
    firewall_suite.add (new TestCase ("stopped", set_up, (fixture) => firewall_that_is_stopped_can_be_started (), tear_down));
    firewall_suite.add (new TestCase ("protection", set_up, (fixture) => firewall_shows_and_changes_the_protection (), tear_down));
    firewall_suite.add (new TestCase ("rules", set_up, (fixture) => firewall_rules_are_turned_off_kept_and_deleted (), tear_down));
    firewall_suite.add (new TestCase ("add-rule", set_up, (fixture) => firewall_adds_the_rule_described (), tear_down));
    pages_suite.add (new TestCase ("plug", set_up, (fixture) => the_plug_opens_the_page_asked_for (), tear_down));
    TestSuite.get_root ().add_suite ((owned) pages_suite);
    TestSuite.get_root ().add_suite ((owned) game_protection_suite);
    TestSuite.get_root ().add_suite ((owned) history_suite);
    TestSuite.get_root ().add_suite ((owned) firewall_suite);
    var result = Test.run ();
    // Stopped by hand, and never released: releasing it waits for GTK to let go of the bus, which it does not
    test_bus.stop ();
    test_bus.ref ();
    try {
        Process.spawn_sync (null, { "rm", "-rf", root }, null, SpawnFlags.SEARCH_PATH, null);
    } catch (SpawnError e) {
        warning ("%s", e.message);
    }
    return result;
}
