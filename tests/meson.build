# Built only for `meson test`
configure_file(
    input: meson.project_source_root() / 'data' / 'security-privacy.gschema.xml',
    output: 'security-privacy.gschema.xml',
    copy: true,
)
schemas = custom_target(
    'test-schemas',
    output: 'gschemas.compiled',
    command: [find_program('glib-compile-schemas'), '--strict', '--targetdir=@OUTDIR@', meson.current_build_dir()],
    build_by_default: false,
)

test('firewall', executable(
    'test-firewall',
    'FirewallTest.vala',
    meson.project_source_root() / 'src' / 'FirewallHelpers.vala',
    dependencies: [
        dependency('gio-2.0'),
        dependency('glib-2.0'),
        dependency('gobject-2.0'),
        dependency('gee-0.8'),
    ],
    build_by_default: false,
), env: {'GSETTINGS_SCHEMA_DIR': meson.current_build_dir(), 'GSETTINGS_BACKEND': 'memory'}, depends: schemas)

# The pages, against stand-ins for the services they talk to. Exits 77 without a display.
configure_file(
    input: 'schemas' / 'others.gschema.xml',
    output: 'others.gschema.xml',
    copy: true,
)

test('pages', executable(
    'test-pages',
    'FakeServices.vala',
    'PagesTest.vala',
    pkgdatadir_declaration,
    plug_files,
    plug_resources,
    dependencies: plug_dependencies,
    build_by_default: false,
), env: {'GSETTINGS_SCHEMA_DIR': meson.current_build_dir(), 'GSETTINGS_BACKEND': 'memory'}, depends: schemas,
    timeout: 120)
