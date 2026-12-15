/*
 * SPDX-License-Identifier: LGPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop Project
 */

/* The account's activity history, kept by oculus-activity */
[DBus (name = "com.oculusdesktop.Activity1")]
public interface SecurityPrivacy.Activity : Object {
    public abstract async HashTable<string, Variant>[] get_events (int64 from, int64 to, uint limit)
        throws GLib.Error;
    public abstract async void get_state (out bool record, out bool managed) throws GLib.Error;
    public abstract async string[] get_excluded () throws GLib.Error;
    public abstract async void set_excluded (string[] apps) throws GLib.Error;
    public abstract async void clear (int64 from, int64 to) throws GLib.Error;

    public signal void changed ();

    private static Activity? instance = null;

    public static async Activity get_default () throws GLib.Error {
        if (instance == null) {
            instance = yield Bus.get_proxy<Activity> (BusType.SESSION, "com.oculusdesktop.Activity1",
                                                      "/com/oculusdesktop/Activity1");
        }
        return instance;
    }
}
