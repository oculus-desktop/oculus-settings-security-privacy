// Stand-ins for firewalld, systemd, polkit, logind, accountsservice, app services, the permission store and the activity service,
// all on one private bus that doubles as the system bus. Every call is recorded.

namespace Fake {
    private Mutex mutex;
    private GenericArray<string> calls;
    private HashTable<string, Variant> replies;
    private HashTable<string, string> failures;
    // table/id -> permissions, as the permission store keeps them
    private HashTable<string, Variant> store;
    private DBusConnection connection;

    public const string[] NAMES = {
        "org.fedoraproject.FirewallD1", "org.freedesktop.systemd1", "org.freedesktop.PolicyKit1",
        "org.freedesktop.login1", "com.oculusdesktop.AppServices", "org.freedesktop.impl.portal.PermissionStore",
        "com.oculusdesktop.Activity1", "org.freedesktop.Accounts"
    };

    public void start (string address) {
        calls = new GenericArray<string> ();
        replies = new HashTable<string, Variant> (str_hash, str_equal);
        failures = new HashTable<string, string> (str_hash, str_equal);
        store = new HashTable<string, Variant> (str_hash, str_equal);
        try {
            // The filter runs on GDBus's own thread, so the program's blocking calls are answered
            connection = new DBusConnection.for_address_sync (
                address,
                DBusConnectionFlags.AUTHENTICATION_CLIENT | DBusConnectionFlags.MESSAGE_BUS_CONNECTION
            );
            connection.add_filter (on_message);
            foreach (unowned var name in NAMES) {
                connection.call_sync (
                    "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName",
                    new Variant ("(su)", name, (uint32) 4), null, DBusCallFlags.NONE, -1
                );
            }
        } catch (Error e) {
            error ("%s", e.message);
        }

        // Answers for pages a test is not about
        reply ("GetState", "(true, false)");
        reply ("GetEvents", "(@aa{sv} [],)");
        reply ("GetExcluded", "(@as [],)");
        reply ("ListGrants", "('[]',)");
        // Granite asks accountsservice which colour scheme the account prefers
        reply ("FindUserById", "(objectpath '/org/freedesktop/Accounts/User1000',)");
        reply ("FindUserByName", "(objectpath '/org/freedesktop/Accounts/User1000',)");
    }

    private Variant? permission_store (string method, Variant body) {
        if (method == "List") {
            var table = body.get_child_value (0).get_string () + "/";
            string[] ids = {};
            store.foreach ((key, value) => {
                if (key.has_prefix (table)) {
                    ids += key.substring (table.length);
                }
            });
            return new Variant.tuple ({ new Variant.strv (ids) });
        } else if (method == "Lookup") {
            var key = "%s/%s".printf (body.get_child_value (0).get_string (), body.get_child_value (1).get_string ());
            var permissions = store[key];
            if (permissions != null) {
                return new Variant.tuple ({ permissions, new Variant.variant (new Variant.byte (0)) });
            }
        } else if (method == "Delete") {
            store.remove (
                "%s/%s".printf (body.get_child_value (0).get_string (), body.get_child_value (1).get_string ())
            );
            return new Variant.tuple ({});
        }
        return null;
    }

    private DBusMessage? on_message (DBusConnection bus, owned DBusMessage message, bool incoming) {
        if (!incoming || message.get_message_type () != DBusMessageType.METHOD_CALL) {
            return message;
        }
        var method = message.get_member ();
        var body = message.get_body ();
        mutex.lock ();
        calls.add (body != null ? "%s %s".printf (method, body.print (false)) : method);
        var failure = failures[method];
        var reply = replies[method];
        if (failure == null && reply == null && body != null && message.get_interface () == "org.freedesktop.impl.portal.PermissionStore") {
            reply = permission_store (method, body);
            if (reply == null && method == "Lookup") {
                failure = "No entry";
            }
        }
        if (method == "GetAll") {
            reply = new Variant.tuple ({ new Variant.array (new VariantType ("{sv}"), {}) });
        }
        if (method == "Get" && message.get_path ().has_prefix ("/org/freedesktop/Accounts")) {
            // No preference of any kind
            reply = new Variant.tuple ({ new Variant.variant (new Variant.int32 (0)) });
        }
        mutex.unlock ();

        var answer = new DBusMessage.method_reply (message);
        if (failure != null) {
            answer = new DBusMessage.method_error_literal (message, "org.freedesktop.DBus.Error.Failed", failure);
        } else if (reply != null) {
            answer.set_body (reply);
        }
        try {
            bus.send_message (answer, DBusSendMessageFlags.NONE, null);
        } catch (Error e) {
            error ("%s", e.message);
        }
        return null;
    }

    public void reply (string method, string value) {
        try {
            var parsed = Variant.parse (null, value);
            mutex.lock ();
            failures.remove (method);
            replies[method] = parsed;
            mutex.unlock ();
        } catch (VariantParseError e) {
            error ("%s: %s", method, e.message);
        }
    }

    public void fail (string method, string message) {
        mutex.lock ();
        failures[method] = message;
        mutex.unlock ();
    }

    public void succeed (string method) {
        mutex.lock ();
        failures.remove (method);
        mutex.unlock ();
    }

    public void remember (string table, string id, string permissions) {
        try {
            var parsed = Variant.parse (new VariantType ("a{sas}"), permissions);
            mutex.lock ();
            store["%s/%s".printf (table, id)] = parsed;
            mutex.unlock ();
        } catch (VariantParseError e) {
            error ("%s", e.message);
        }
    }

    public void forget_all () {
        mutex.lock ();
        store.remove_all ();
        mutex.unlock ();
    }

    public void emit (string path, string iface, string signal_name, string? parameters) {
        try {
            connection.emit_signal (
                null, path, iface, signal_name, parameters != null ? Variant.parse (null, parameters) : null
            );
            connection.flush_sync ();
        } catch (Error e) {
            error ("%s", e.message);
        }
    }

    // The calls made so far that start with `prefix`
    public string[] made (string prefix) {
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

    public void clear_calls () {
        mutex.lock ();
        calls.length = 0;
        mutex.unlock ();
    }
}
