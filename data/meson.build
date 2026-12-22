i18n.merge_file(
    input: 'security-privacy.metainfo.xml.in',
    output: gettext_name + '.metainfo.xml',
    po_dir: meson.project_source_root() / 'po' / 'extra',
    type: 'xml',
    install: true,
    install_dir: datadir / 'metainfo'
)

install_data(
    'security-privacy.gschema.xml',
    rename: gettext_name + '.gschema.xml',
    install_dir: datadir / 'glib-2.0' / 'schemas'
)

i18n.merge_file(
    input: 'com.oculusdesktop.gameprotection.policy.in',
    output: 'com.oculusdesktop.gameprotection.policy',
    po_dir: meson.project_source_root() / 'po',
    install: true,
    install_dir: datadir / 'polkit-1' / 'actions'
)

install_data('../helper/oculus-game-protection', install_dir: prefix / get_option('libexecdir'), install_mode: 'rwxr-xr-x')
