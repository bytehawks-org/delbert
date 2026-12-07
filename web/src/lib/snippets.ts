/**
 * One example resource per verb (docs/POLICY.md), inserted by the policy editor as an item of
 * `spec.resources` (four spaces of indentation). Each is valid as it stands; names, paths and
 * hosts are placeholders to change. `snippets.test` keeps them valid against the Core.
 */
export const SNIPPETS: Record<string, string> = {
  file: `    - id: app-dir
      file: { path: /srv/app, state: directory, owner: root, group: root, mode: "0755" }
`,
  copy: `    - id: app-conf
      copy: { src: "artifact://app.conf", dest: /etc/app/app.conf, mode: "0644" }
`,
  copy_secret: `    - id: tls-key
      copy: { content_secret: web-tls, content_secret_field: key, dest: /etc/ssl/private/web.key, mode: "0600" }
`,
  template: `    - id: motd
      template: { src: "artifact://motd.j2", dest: /etc/motd, vars: { team: ops } }
`,
  line_in_file: `    - id: no-root-ssh
      line_in_file: { path: /etc/ssh/sshd_config, regexp: '^#?\\s*PermitRootLogin\\b', line: "PermitRootLogin no" }
`,
  block_in_file: `    - id: hosts-block
      block_in_file:
        path: /etc/hosts
        block: |
          192.168.10.20 db.example.com
`,
  get_url: `    - id: exporter
      get_url:
        url: "https://downloads.example.com/exporter.tar.gz"
        dest: /opt/exporter.tar.gz
        sha256: "0000000000000000000000000000000000000000000000000000000000000000"   # the real hash
`,
  package: `    - id: nginx
      package: { name: nginx, state: present }
`,
  service: `    - id: nginx-running
      service: { name: nginx, state: started, enabled: true }
`,
  user: `    - id: deploy-group
      group: { name: deploy, gid: 1800 }
    - id: deploy-user
      user: { name: deploy, uid: 1800, group: deploy, shell: /bin/bash, home: /home/deploy, create_home: true }
      depends_on: [deploy-group]
`,
  sysctl: `    - id: ip-forward
      sysctl: { key: net.ipv4.ip_forward, value: "1" }
`,
  cron: `    - id: nightly-backup
      cron:
        name: backup
        schedule: "30 2 * * 1-5"
        command: [/usr/local/bin/backup.sh, --target, /srv/backup]   # needs DELBERT_CRON_ALLOW on the host
`,
  mount: `    - id: share
      mount: { path: /srv/share, src: "nas.example.com:/export", fstype: nfs, opts: "ro,noexec" }
`,
  command: `    - id: init-db
      command:
        argv: [/usr/local/bin/init-db]   # needs the local allow-list on the host
        creates: /var/lib/app/.initialised
        user: app
        timeout_seconds: 300
`,
  tls_watch: `    - id: watch-web
      tls_watch: { paths: [/etc/letsencrypt/live/www.example.com/fullchain.pem], warn_before: 21d }
`,
  certificate: `    - id: web-cert
      certificate:
        issuer: le                       # an ACME issuer of the tenant
        domains: [www.example.com]
        http01: { webroot: /var/www/acme }
        cert_path: /etc/ssl/web.crt
        key_path: /etc/ssl/web.key
`,
  container: `    - id: app
      container:
        name: app
        image: registry.example.com/app:1.0   # a digest is recommended
        ports: ["8080:80"]
        restart: unless-stopped
`,
};
