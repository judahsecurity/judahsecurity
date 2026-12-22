"""Which installed packages are the component an advisory names.

Oracle names components the way advisories do (``openssl``, ``pillow``,
``log4j``). Hosts name packages the way their package manager does
(``libssl3``, ``python3-pil``, ``liblog4j2-java``). Without this table a
question about ``openssl`` only matched a package literally called
``openssl`` (Debian's command-line tool), and could read as "not used" while
``libssl3`` was loaded by every TLS server on the host.

Rules:

* A component's packages are its explicit aliases below and its own name.
  A component without an entry also matches the distribution conventions in
  ``_PREFIXES`` (Debian ``python3-<name>``, ``node-<name>``,
  ``ruby-<name>``). Conventions never apply to a listed component, so
  ``git`` does not match ``python3-git`` (GitPython).
* Debian's 64-bit time transition renamed many libraries with a ``t64``
  suffix (``libssl3t64``); a package key ending in ``t64`` also matches the
  key without it.
* ``VENDORED`` components are commonly bundled or statically linked into
  other packages (Python wheels, Node, Java fat jars). The runtime agent only
  sees the system package's files being loaded, so for these it may say
  "used" but never "not used" or "not running".

Keys are compared after ``component_key`` normalization (lowercase letters
and digits only).
"""

from __future__ import annotations

import re

# component → package names on Debian/Ubuntu (dpkg), RHEL/Fedora (rpm), Alpine (apk) and language registries.
ALIASES: dict[str, list[str]] = {
    "openssl": ["openssl", "libssl3", "libssl1.1", "libssl1.0.0", "libssl1.0.2", "openssl-libs",
                "libopenssl3", "libcrypto3", "libssl"],
    "zlib": ["zlib1g", "zlib", "zlib-ng-compat"],
    "glibc": ["libc6", "glibc", "libc-bin", "glibc-common"],
    "curl": ["curl", "libcurl4", "libcurl3-gnutls", "libcurl3-nss", "libcurl", "libcurl-minimal", "curl-minimal"],
    "libcurl": ["libcurl4", "libcurl3-gnutls", "libcurl3-nss", "libcurl", "libcurl-minimal"],
    "libxml2": ["libxml2", "libxml2-utils"],
    "expat": ["libexpat1", "expat", "libexpat"],
    "sqlite": ["libsqlite3-0", "sqlite-libs", "sqlite3", "sqlite", "sqlite-libs3"],
    "openssh": ["openssh-server", "openssh-client", "openssh-clients", "openssh", "openssh-sftp-server"],
    "xz": ["xz-utils", "liblzma5", "xz-libs", "xz"],
    "liblzma": ["liblzma5", "xz-libs"],
    "systemd": ["systemd", "libsystemd0", "libudev1", "systemd-libs", "systemd-udev"],
    "log4j": ["liblog4j2-java", "log4j-core", "log4j", "log4j2"],
    "libwebp": ["libwebp7", "libwebp6", "libwebp", "libwebpdemux2", "libwebpmux3", "libwebp-tools"],
    "libpng": ["libpng16-16", "libpng", "libpng16"],
    "libjpeg": ["libjpeg-turbo8", "libjpeg62-turbo", "libjpeg-turbo", "libjpeg8"],
    "libtiff": ["libtiff6", "libtiff5", "libtiff"],
    "freetype": ["libfreetype6", "freetype", "libfreetype"],
    "gnutls": ["libgnutls30", "gnutls"],
    "nss": ["libnss3", "nss", "nss-util"],
    "krb5": ["libkrb5-3", "krb5-libs", "libkrb5support0", "libgssapi-krb5-2"],
    "openldap": ["libldap2", "libldap-2.5-0", "libldap-common", "openldap", "openldap-clients"],
    "pcre2": ["libpcre2-8-0", "pcre2", "libpcre2-8"],
    "libssh": ["libssh-4", "libssh"],
    "libssh2": ["libssh2-1", "libssh2"],
    "nginx": ["nginx", "nginx-core", "nginx-common", "nginx-full", "nginx-light", "nginx-extras"],
    "apache": ["apache2", "apache2-bin", "httpd", "httpd-core"],
    "httpd": ["apache2", "apache2-bin", "httpd", "httpd-core"],
    "nodejs": ["nodejs", "node", "libnode115", "libnode109", "libnode72"],
    "node": ["nodejs", "node", "libnode115", "libnode109", "libnode72"],
    "imagemagick": ["imagemagick", "imagemagick-6.q16", "libmagickcore-6.q16-7", "libmagickcore-6.q16-6",
                    "imagemagick-libs", "imagemagick7"],
    "ghostscript": ["ghostscript", "libgs10", "libgs9", "libgs"],
    "polkit": ["policykit-1", "polkitd", "polkit", "libpolkit-gobject-1-0"],
    "sudo": ["sudo", "sudo-ldap"],
    "bash": ["bash"],
    "perl": ["perl", "perl-base", "perl-libs"],
    "git": ["git", "git-core"],
    "vim": ["vim", "vim-tiny", "vim-runtime", "vim-minimal", "vim-common"],
    "libarchive": ["libarchive13", "libarchive"],
    "gzip": ["gzip"],
    "pillow": ["pillow", "python3-pil", "python3-pillow", "python-pillow"],
    "pyyaml": ["pyyaml", "python3-yaml"],
    "cryptography": ["cryptography", "python3-cryptography"],
    "jinja2": ["jinja2", "python3-jinja2"],
    "urllib3": ["urllib3", "python3-urllib3"],
}

# Commonly bundled or statically linked elsewhere: never claim absence from system packages alone.
VENDORED = {"openssl", "zlib", "sqlite", "expat", "libxml2", "curl", "libcurl", "libpng", "libjpeg", "libwebp",
            "libtiff", "freetype", "pcre2", "libssh2", "nss", "xz", "liblzma", "log4j"}

# Distribution names for language-registry packages: python3-<name>, node-<name>, ruby-<name>.
_PREFIXES = ("python3", "python", "node", "ruby")


def _key(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(name or "").lower())


_ALIAS_KEYS = {_key(c): {_key(p) for p in pkgs} for c, pkgs in ALIASES.items()}
_VENDORED_KEYS = {_key(c) for c in VENDORED}


def package_keys(component: str) -> set[str]:
    """Normalized package keys that count as this component."""
    key = _key(component)
    if not key:
        return set()
    if key in _ALIAS_KEYS:
        # An explicit entry is complete: no conventions, so "git" never matches python3-git (GitPython).
        return {key} | _ALIAS_KEYS[key]
    return {key} | {p + key for p in _PREFIXES}


def matches(component: str, package_key: str) -> bool:
    """Does an installed package (normalized key) belong to this component?"""
    keys = package_keys(component)
    return package_key in keys or (package_key.endswith("t64") and package_key[:-3] in keys)


def vendored(component: str) -> bool:
    return _key(component) in _VENDORED_KEYS
