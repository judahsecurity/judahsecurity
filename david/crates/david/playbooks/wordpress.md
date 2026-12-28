WordPress
- Read version, theme and plugins from the pages, /wp-json/ and readme files. Known holes come from old plugins far more often than from WordPress.
- Look at /wp-json/wp/v2/users, at plugin routes under /wp-json/, at admin-ajax.php actions, and at backups such as wp-config.php.bak.
- admin-ajax actions open to anonymous users often lack an access check: read what the page's script sends and repeat it.
- run_command with nuclei and its WordPress templates, limited to this host, checks known holes. A version match alone is unverified: show the effect.
