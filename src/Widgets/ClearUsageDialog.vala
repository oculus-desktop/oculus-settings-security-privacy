/*
 * SPDX-License-Identifier: LGPL-3.0-or-later
 * SPDX-FileCopyrightText: 2014-2023 elementary, Inc. (https://elementary.io)
 * Authored by: Corentin Noël <corentin@elementaryos.org>
 */

public class SecurityPrivacy.Widgets.ClearUsageDialog : Granite.MessageDialog {
    private Granite.DatePicker to_datepicker;
    private Granite.DatePicker from_datepicker;
    private Gtk.CheckButton all_time_radio;
    private Gtk.CheckButton from_radio;
    private Gtk.CheckButton past_hour_radio;
    private Gtk.CheckButton past_day_radio;
    private Gtk.CheckButton past_week_radio;
    public SecurityPrivacy.Activity activity { get; construct; }

    public ClearUsageDialog (SecurityPrivacy.Activity activity) {
        Object (
            activity: activity,
            buttons: Gtk.ButtonsType.CANCEL,
            image_icon: new ThemedIcon ("document-open-recent"),
            badge_icon: new ThemedIcon ("edit-delete"),
            primary_text: _("Clear system-collected file and app usage history"),
            secondary_text: _("The data from the selected time frame will be permanently deleted and cannot be restored")
        );
    }

    construct {
        past_hour_radio = new Gtk.CheckButton.with_label (_("The past hour")) {
            active = true
        };

        past_day_radio = new Gtk.CheckButton.with_label (_("The past day")) {
            group = past_hour_radio
        };

        past_week_radio = new Gtk.CheckButton.with_label (_("The past week")) {
            group = past_hour_radio
        };

        from_radio = new Gtk.CheckButton.with_label (_("From:")) {
            group = past_hour_radio
        };

        all_time_radio = new Gtk.CheckButton.with_label (_("All time")) {
            group = past_hour_radio
        };

        from_datepicker = new Granite.DatePicker ();
        var to_label = new Gtk.Label (_("To:"));
        to_datepicker = new Granite.DatePicker ();

        var grid = new Gtk.Grid () {
            column_spacing = 12,
            row_spacing = 6
        };
        grid.attach (past_hour_radio, 0, 1, 4);
        grid.attach (past_day_radio, 0, 2, 4);
        grid.attach (past_week_radio, 0, 3, 4);
        grid.attach (from_radio, 0, 4);
        grid.attach (from_datepicker, 1, 4);
        grid.attach (to_label, 2, 4);
        grid.attach (to_datepicker, 3, 4);
        grid.attach (all_time_radio, 0, 5, 4);

        custom_bin.append (grid);

        var clear_button = add_button (_("Clear History"), Gtk.ResponseType.APPLY);
        clear_button.add_css_class (Granite.STYLE_CLASS_DESTRUCTIVE_ACTION);

        response.connect ((response) => {
            if (response == Gtk.ResponseType.APPLY) {
                on_clear_data ();
            }

            close ();
        });
    }

    private static int64 day_start (DateTime date) {
        return new DateTime.local (date.get_year (), date.get_month (), date.get_day_of_month (), 0, 0, 0).to_unix ();
    }

    /* The service also takes the entries of that time out of the lists of recently used files */
    private void on_clear_data () {
        var now = new DateTime.now_utc ().to_unix ();
        int64 from = 0;
        var to = int64.MAX;

        if (past_hour_radio.active) {
            from = now - 60 * 60;
        } else if (past_day_radio.active) {
            from = now - 24 * 60 * 60;
        } else if (past_week_radio.active) {
            from = now - 7 * 24 * 60 * 60;
        } else if (from_radio.active) {
            from = day_start (from_datepicker.date);
            // Up to the end of the last day
            to = day_start (to_datepicker.date.add_days (1));
        }

        activity.clear.begin (from, to, (obj, res) => {
            try {
                activity.clear.end (res);
            } catch (Error e) {
                warning ("Could not clear the history: %s", e.message);
            }
        });
    }
}
