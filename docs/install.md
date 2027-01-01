# From an empty server to the trap

We followed these steps on a new boxd machine on 1 January 2027 (4 vCPU, 15 GB of memory, Ubuntu 24.04, kernel 6.18). The trap was set, and `./rewind rounds 3` then played the whole attack three times: 3 of 3 held. Run everything in one terminal on the server.

Is virtax 0.1.25 on your server already? Start at step 3.

## 1. Let virtax's installer in

It reaches the server over SSH, even when it is the same server, and needs the headers of your kernel.

```sh
sudo apt install openssh-server linux-headers-$(uname -r)
[ -f ~/.ssh/id_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -f ~/.ssh/id_ed25519
cat ~/.ssh/id_ed25519.pub >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys
```

A boxd machine comes with its SSH service locked. Unlock it, for keys only:

```sh
echo "PasswordAuthentication no" | sudo tee /etc/ssh/sshd_config.d/00-keys-only.conf
sudo systemctl unmask ssh.service ssh.socket; sudo ssh-keygen -A; sudo systemctl daemon-reload
sudo systemctl enable --now ssh.socket; sudo systemctl start ssh.service
```

This has to say `ssh ok`:

```sh
IP=$(ip route get 1.1.1.1 | grep -oP 'src \K\S+')
ssh -n -o StrictHostKeyChecking=accept-new $USER@$IP 'sudo -n true' && echo "ssh ok"
```

## 2. Install virtax 0.1.25

Newer versions are out, but this is the one we tested with. This writes the settings with your server's own address and network card, and a pool of 50 GiB for the saves:

```sh
mkdir -p ~/virtax-one && cd ~/virtax-one
curl -fsSL https://storage.googleapis.com/virtax-releases/install-virtax-install.sh | sh
IP=$(ip route get 1.1.1.1 | grep -oP 'src \K\S+') CARD=$(ip route get 1.1.1.1 | grep -oP 'dev \K\S+')
cat > cluster.toml <<END
[release]
url = "https://storage.googleapis.com/virtax-releases"
version = "0.1.25"
[cluster]
ssh = "$USER@$IP"
at = "$IP"
name_servers = ["1.1.1.1", "8.8.8.8"]
[[cluster.ranges]]
name = "ports"
use = "ports"
blocks = ["$IP/32"]
only = [{ from = 30000, to = 32767 }]
[[cluster.ranges]]
name = "hosts"
use = "hosts"
blocks = ["$IP/32"]
[cluster.worker]
outside = "$CARD"
[[control]]
name = "ctl-0"
[[worker]]
name = "worker-0"
[worker.storage.pools.local]
file = "/var/lib/virtax/pool.img"
size = "50GiB"
[[ingress]]
name = "ingress-0"
addresses = ["$IP"]
END
./virtax-install up cluster.toml --dry-run
```

It should name release `0.1.25`. Then install it, which takes a few minutes at most:

```sh
./virtax-install up cluster.toml
```

More about these settings is in [virtax's own guide](https://docs.virtax.dev/setup/install/one-server.md).

## 3. Get Rewind

It needs Node.js 22 or later.

```sh
sudo apt install clang gcc libbpf-dev libelf-dev zlib1g-dev linux-tools-generic
cd ~ && git clone https://github.com/helenn-szn/Rewind && cd Rewind
export VIRTAX_API=$(ip route get 1.1.1.1 | grep -oP 'src \K\S+')
export VIRTAX_API_KEY="$(cat ~/virtax-one/.virtax-state/api-key)"
```

## 4. Let virtax's machines out

To make the company, one machine downloads its programs from the internet, once. Docker and most firewalls stop that, and Docker is on every boxd machine. See what your server does:

```sh
sudo iptables -S FORWARD | head -1
```

If it says `-P FORWARD DROP`, add virtax's two rules. They last until the server restarts.

```sh
C=FORWARD; sudo iptables -S DOCKER-USER >/dev/null 2>&1 && C=DOCKER-USER
sudo iptables -I $C -s 10.64.0.0/10 -j ACCEPT
sudo iptables -I $C -d 10.64.0.0/10 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
```

This does not open the trap. An attacker's copies have no way out in virtax itself, and the guard stops and tells every try.

## 5. Set the trap

```sh
./rewind up company
```

It ends with *The trap is set*, how to be the attacker, and the link to the screen. To check the whole attack by itself instead, run `./rewind rounds 3`.
