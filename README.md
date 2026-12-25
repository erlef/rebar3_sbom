<!--
  SPDX-License-Identifier: BSD-3-Clause
  SPDX-FileCopyrightText: 2019 Bram Verburg
  SPDX-FileCopyrightText: 2024 Stritzinger GmbH
-->

# Rebar3 SBoM

[![EEF Security WG project](https://img.shields.io/badge/EEF-Security-black)](https://github.com/erlef/security-wg)
[![.github/workflows/branch_main.yml](https://github.com/erlef/rebar3_sbom/actions/workflows/branch_main.yml/badge.svg)](https://github.com/erlef/rebar3_sbom/actions/workflows/branch_main.yml)
[![REUSE status](https://api.reuse.software/badge/github.com/erlef/rebar3_sbom)](https://api.reuse.software/info/github.com/erlef/rebar3_sbom)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/erlef/rebar3_sbom/badge)](https://scorecard.dev/viewer/?uri=github.com/erlef/rebar3_sbom)
[![Coverage Status](https://coveralls.io/repos/github/erlef/rebar3_sbom/badge.svg?branch=main)](https://coveralls.io/github/erlef/rebar3_sbom?branch=main)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/11547/badge)](https://www.bestpractices.dev/projects/11547)

Generates a Software Bill-of-Materials (SBoM) in CycloneDX format

## Use

Add rebar3_sbom to your rebar config, either in a project or globally in
`~/.config/rebar3/rebar.config`:

```erlang
{plugins, [rebar3_sbom]}.
```

Then run the `sbom` task on a project:

```
$ rebar3 sbom
===> Verifying dependencies...
===> CycloneDX SBoM written to bom.xml
```

## Configuration

You can configure additional SBoM metadata in your `rebar.config`:

```erlang
{rebar3_sbom, [
    {sbom_manufacturer, #{          % Optional, all fields inside are optional
        name => "Your Organization",
        url => ["https://example.com", "https://another-example.com"],
        address => #{
            country => "Country",
            region => "State",
            locality => "City",
            post_office_box_number => "1",
            postal_code => "12345",
            street_address => "Street Address"
        },
        contact => [
            #{name => "John Doe",
                email => "support@example.com",
                phone => "123456789"}
        ]
    }},
    {sbom_licenses, ["Apache-2.0"]} % Optional
]}.
```

**Note:**
- `sbom_manufacturer` (optional) identifies who is **producing the SBoM document**
  (typically your organization or CI environment), not necessarily who developed
  the software. If omitted, the manufacturer field is not included in the SBoM.
- `sbom_licenses` (optional) specifies the licenses for the **SBoM document itself**
  (the metadata), not your project. If omitted, it defaults to the same licenses
  as your project (from the `.app.src` file).
- Your project's licenses are automatically read from the `.app.src` file and
  appear in `metadata.component.licenses`.


## Command Line Options

The following command line options are supported:

    -F, --format  the file format of the SBoM output, [xml|json], [default: xml]
    -o, --output  the full path to the SBoM output file [default: ./bom.[xml|json]]
    -f, --force   overwite existing files without prompting for confirmation
                  [default: false]
    -V, --strict_version modify the version number of the BoM only when the content changes
                  [default: true]
    -a  --author  the author of the SBoM
    --include-otp include the Erlang/OTP runtime components [default: false]

**Author Fallback:** If `--author` is not specified, the plugin will fall back
to the `GITHUB_ACTOR` environment variable. If that variable isn't set, it will
use the authors from the project's `.app.src` file.

By default only dependencies in the 'default' profile are included. To
generate an SBoM covering development environments specify the relevant
profiles using 'as':

```bash
$ rebar3 as default,test,docs sbom -o dev_bom.xml
```

## OTP Runtime Components

With `--include-otp`, or `{include_otp, true}` in the `rebar3_sbom` options,
the SBoM also lists Erlang/OTP, ERTS and the OTP applications the project
needs, so scanners can match OTP advisories:

    pkg:otp/ssl@11.8.1?repository_url=https%3A%2F%2Fgithub.com%2Ferlang%2Fotp&vcs_url=git%2Bhttps%3A%2F%2Fgithub.com%2Ferlang%2Fotp.git

The OTP applications are the ones listed in `applications`,
`included_applications` and `optional_applications` of your apps and their
dependencies, together with the OTP applications those depend on.

The versions are read from the runtime rebar3 runs on. That is the runtime a
release built by the same rebar3 bundles with `include_erts`. If the release
runs on a different OTP installation, generate the SBoM with that one.

## Hash Generation

For the main component (`metadata.component`), the plugin computes the SHA-256 hash of the release tarball (`<name>-<version>.tar.gz`) found in the release directory.

If the tarball does not exist (e.g., because `rebar3 tar` hasn't been run), no hash is included for the main component, and a warning is logged.

## CPE Generation

The plugin automatically generates a CPE (Common Platform Enumeration) identifier for the main component (`metadata.component`) using the GitHub link from your project's `.app.src` file. If no GitHub link is present, the CPE field is omitted from the SBoM.

To ensure CPE generation, add a GitHub link to your `.app.src` file. For example:

```erlang
{application, my_app, [
    ...
    {links, [
        {"GitHub", "https://github.com/your-org/my_app"}
    ]}
]}.
```

## External References

The plugin supports external references for components, which are automatically extracted from the `links` field in your `.app.src` file or from Hex metadata for dependencies.

All standard CycloneDX external reference types are supported. Additionally, for convenience, the plugin supports common field names used by the Erlang/Elixir community, which are automatically mapped to their CycloneDX equivalents:

- `"GitHub"` → `"vcs"`
- `"Homepage"` → `"website"`
- `"Changelog"` → `"release-notes"`
- `"Issues"` → `"issue-tracker"`
- `"Documentation"` → `"documentation"`

**Note:** The plugin treats the names (i.e., `"Homepage"`, `"GitHub"`, etc.) in the `links` field as case-insensitive, so `"homepage"` and `"HOMEPAGE"` will also map to `"website"`, for example.

You can use either the standard CycloneDX type names or the community convention names in your `.app.src` file:

```erlang
{application, my_app, [
    ...
    {links, [
        {"GitHub", "https://github.com/example/my_app"},
        {"Homepage", "https://example.com"},
        {"Changelog", "https://github.com/example/my_app/releases"},
        {"Issues", "https://github.com/example/my_app/issues"},
        {"Documentation", "https://example.com/documentation"}
    ]}
]}.
```

Development
-----------

To run the full test suite locally, you need the CycloneDX CLI (`cyclonedx-cli`) available on your `PATH`, as it is used by `rebar3_sbom_validation_SUITE` to validate generated SBOMs.

For example, on macOS or Linux with Homebrew:

    brew tap cyclonedx/cyclonedx
    brew install cyclonedx/cyclonedx/cyclonedx-cli

More informations about the tool: https://github.com/CycloneDX/cyclonedx-cli
