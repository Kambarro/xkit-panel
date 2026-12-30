package doctorapi

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Keep Certbot's CLI, plugin selection and storage intact. Only the ACME
// client is a double; a private network and an audit hook forbid connections.
func TestCertbotReconfigureOffline(t *testing.T) {
	const packages = "/usr/lib/python3/dist-packages/"
	if _, err := os.Stat(packages + "certbot"); err != nil {
		t.Skip(err)
	}
	flags := []string{"-Urmpnf", "--mount-proc", "--propagation", "private"}
	if err := exec.Command("unshare", append(flags, "true")...).Run(); err != nil {
		t.Skip(err)
	}
	lab, err := os.ReadFile("renewal_lab.py")
	if err != nil {
		t.Fatal(err)
	}
	header, _, ok := strings.Cut(string(lab), "def run(")
	_, issue, found := strings.Cut(string(lab), "# Real short-lived")
	issue, _, end := strings.Cut(issue, "requests = []")
	if !ok || !found || !end {
		t.Fatal("renewal fixture boundary changed")
	}
	const probe = `
from importlib.metadata import version
if version('certbot') != '4.0.0':
    print('other package')
    sys.exit(0)

def offline(event, args):
    if event == 'socket.connect':
        raise AssertionError('unexpected network call')

sys.addaudithook(offline)
from certbot._internal import cli, main, renewal
from certbot._internal.plugins import disco, selection, webroot as plugin
plugins = disco.PluginsRegistry.find_all()
assert ('nginx' in plugins) == (sys.argv[2] == 'installed')
web.mkdir(parents=True)
conf.write_text(standalone.replace('standalone', 'nginx').replace('installer = None', 'installer = nginx'))
original = conf.stat().st_ino
# Capture the worker's exact argument vector without executing a real client.
executable('certbot', r'''printf '%s\n' "$@" >/run/args''')
sys.argv[1:] = ['inspect', domain]
worker_api = {}
exec(worker.rsplit('\ntry:\n', 1)[0], worker_api)
assert worker_api['settings']() == ('nginx', 'a' * 32, 'ecdsa')
worker_api['certbot']('nginx')
args = Path('args').read_text().splitlines()
assert args[0] == 'reconfigure' and args[args.index('--installer') + 1] == 'none'
calls = []

class OfflineClient:
    def __init__(self, config, auth, installer):
        assert config.dry_run and config.server == 'https://acme-staging-v02.api.letsencrypt.org/directory'
        assert isinstance(auth, plugin.Authenticator) and installer is None

    def obtain_certificate(self, names, old):
        assert old is None
        calls.append(names)
        return leaf, chain, None, None

main._init_le_client = OfflineClient
assert main.main(args) is None
assert calls == [[domain]] and conf.stat().st_ino != original
cfg = cli.prepare_and_parse_args(plugins, ['renew', '--cert-name', domain, '--non-interactive'])
assert renewal.reconstitute(cfg, str(conf))
installer, auth = selection.choose_configurator_plugins(cfg, plugins, 'certonly')
assert isinstance(auth, plugin.Authenticator) and installer is None
assert cfg.server == 'https://acme-v02.api.letsencrypt.org/directory'
assert cfg.account == 'a' * 32 and cfg.key_type == 'ecdsa' and cfg.webroot_path == [str(web)]
assert (live / 'cert.pem').read_bytes() == leaf
# Also require the worker to accept the unedited writer output.
assert worker_api['settings']() == ('webroot', 'a' * 32, 'ecdsa')
print('ok')
`
	for _, mode := range []string{"installed", "absent"} {
		t.Run(mode, func(t *testing.T) {
			if _, err := os.Stat(packages + "certbot_nginx"); err != nil && mode == "installed" {
				t.Skip(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "unshare", append(flags, "/bin/sh", "-ec", `
 cd /
 for d in /etc /var /run /tmp /root /home /usr/local; do mount -n -t tmpfs -o mode=0755 none "$d"; done
 cd /run; umask 022; mkdir bin
 if [ "$3" = absent ]; then
   for d in /usr/lib/python3/dist-packages/certbot_nginx*; do
     if [ -d "$d" ]; then mount -n -t tmpfs none "$d"; fi
   done
 fi
 PATH=/run/bin exec /usr/bin/python3 -IB -c "$1" "$2" "$3"
`, "offline", header+"# Real short-lived"+issue+probe, renewalWorker, mode)...)
			cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/bin", "HOME=/root", "OPENSSL_CONF=/dev/null"}
			out, err := cmd.CombinedOutput()
			if err == nil && strings.TrimSpace(string(out)) == "other package" {
				t.Skip("requires Certbot 4.0.0 internals")
			}
			if err != nil || strings.TrimSpace(string(out)) != "ok" {
				t.Fatalf("%v: %s", err, out)
			}
		})
	}
}
