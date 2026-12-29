
%global debug_package %{nil}
Name:           oculus-settings-security-privacy
Version:        27.0
Release:        %autorelease -b 17
Summary:        Security and privacy settings page
License:        GPL-3.0-or-later AND LGPL-3.0-or-later
URL:            https://github.com/oculus-desktop/oculus-settings-security-privacy
# This spec lives in the source repository; the archive is "git archive" of the released commit
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  meson
BuildRequires:  gcc
BuildRequires:  vala
BuildRequires:  gettext
BuildRequires:  desktop-file-utils
BuildRequires:  libappstream-glib
BuildRequires:  sassc
BuildRequires:  git
BuildRequires:  pkgconfig(gio-2.0)
BuildRequires:  pkgconfig(glib-2.0)
BuildRequires:  pkgconfig(gobject-2.0)
BuildRequires:  pkgconfig(granite-9)
BuildRequires:  pkgconfig(gtk4)
BuildRequires:  pkgconfig(json-glib-1.0)
BuildRequires:  pkgconfig(polkit-gobject-1)
BuildRequires:  pkgconfig(orbylissettings)
BuildRequires:  pkgconfig(libadwaita-1)
Requires:       firewalld
Requires:       polkit
Requires:       systemd
Requires:       oculus-settings-daemon
# The History page
Requires:       oculus-activity

BuildRequires:  dbus-daemon
BuildRequires:  xorg-x11-server-Xvfb

%description
The page of System Settings for the lock screen, history, the firewall and
location.

It originated at elementary OS
(https://github.com/elementary/settings-security-privacy) and is now maintained
by Oculus Desktop.

%prep
%autosetup

%build
%meson 
%meson_build

%install
%meson_install
%find_lang com.oculusdesktop.settings.security-privacy

%check
# as the repositories' CI runs them: a virtual X display, no accessibility bus, software rendering
export LANG=C.UTF-8 NO_AT_BRIDGE=1 GTK_A11Y=none GSK_RENDERER=cairo GSETTINGS_BACKEND=memory GDK_BACKEND=x11
export XDG_RUNTIME_DIR="$(mktemp -d)"
xvfb-run -a -s '-screen 0 1280x800x24' dbus-run-session -- meson test -C %{_vpath_builddir} --print-errorlogs --timeout-multiplier 3

%files -f com.oculusdesktop.settings.security-privacy.lang
%license COPYING
%{_libdir}/orbylissettings/
%{_libexecdir}/oculus-game-protection
%{_datadir}/glib-2.0/schemas/com.oculusdesktop.settings.security-privacy.gschema.xml
%{_metainfodir}/com.oculusdesktop.settings.security-privacy.metainfo.xml
%{_datadir}/polkit-1/actions/com.oculusdesktop.gameprotection.policy

%changelog
%autochangelog
