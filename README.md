# yubikey-agent

yubikey-agent is a seamless ssh-agent for YubiKeys, with flexible and opinionated post-quantum support.

* **Easy to use.** A one-command setup, one environment variable, and it just runs in the background.
* **Indestructible.** Tolerates unplugging, sleep, and suspend. Never needs restarting.
* **Compatible.** Provides multiple public keys to work with all services and servers.
* **Secure.** The best post-quantum security for each YubiKey and server combination. The key (or part of it) is generated on the YubiKey and can't be extracted. Every session requires the PIN, every login requires a touch. Setup takes care of PUK and management key. We choose key types for you based on security and compatibility.

Written in pure Go, it's based on [github.com/go-piv/piv-go](https://github.com/go-piv/piv-go) and [golang.org/x/crypto/ssh](https://golang.org/x/crypto/ssh).

![](screenshot.png)

## Post-quantum keys and avoiding 256-bit elliptic curves

Starting in `yubikey-agent` v0.2.0, `yubikey-agent -setup` generates a set of
post-quantum and classical keys on the YubiKey, from most secure to most compatible.
It helps you do your best following [the recent AI cryptanalysis advances][].

[the recent AI cryptanalysis advances]: https://words.filippo.io/nsa-advisory/

All you need to do is pick the first (and only the first!) one that works for
the server or service you are configuring. The agent will automatically offer
all of them when logging in.

**Do not** add all keys to the same server or service.
Similarly, don't use `ssh-copy-id` which does exactly that.

> [!TIP]
> You can and should run `yubikey-agent -setup` on previously-configured YubiKeys
> to generate the new post-quantum and classical keys!
>
> Your old key will remain available, although you should replace it
> with a stronger one wherever you configured it.
> ([See below](#trying-or-choosing-a-specific-key-for-a-server)
> for commands to test the new key before removing the old one.)

If you have a YubiKey 6, `yubikey-agent` will generate:

* an `ssh-mldsa44-ed25519` key with the ML-DSA-44 half in hardware (compatible with OpenSSH 10.6+)
* an `ecdsa-sha2-nistp384` key in hardware (widely compatible, not post-quantum)

If you have a YubiKey 5.7+, `yubikey-agent` will generate:

* an `ssh-mldsa87-p384` key with the P-384 half in hardware (compatible with OpenSSH 10.7+)
* an `ssh-mldsa44-ed25519` key with the Ed25519 half in hardware (compatible with OpenSSH 10.6+)
* an `ecdsa-sha2-nistp384` key in hardware (widely compatible, not post-quantum)

If you have an older YubiKey, `yubikey-agent` will generate:

* an `ssh-mldsa87-p384` key with the P-384 half in hardware (compatible with OpenSSH 10.7+)
* an `ecdsa-sha2-nistp384` key in hardware (widely compatible, not post-quantum)

The half that's not generated in hardware is stored PIN-protected on the YubiKey
so you won't lose it (but it can be extracted by an attacker that knows the PIN
and has access to the YubiKey).

This is the best we can do with each YubiKey model. Versions before 5.7 will be
in a tight spot for a while because OpenSSH's initial choice of post-quantum
hybrid did not include an elliptic curve widely available in hardware.

> [!NOTE]
> `yubikey-agent` doesn't generate P-256 or Ed25519 keys by default anymore.
> If you need one, use `yubikey-agent -setup -include-weak-compatibility-key`.

## Installation

### macOS

```
brew install yubikey-agent
brew services start yubikey-agent
yubikey-agent -setup # generate new keys on the YubiKey
```

Then add the following line to your `~/.zshrc` and restart the shell.

```
export SSH_AUTH_SOCK="$(brew --prefix)/var/run/yubikey-agent.sock"
```

### Linux

Distribution packages can lag behind releases.
The post-quantum keys need `yubikey-agent` v0.2.0 or later.

#### Homebrew

On systemd-based distributions without an up-to-date package, you can use
[Homebrew](https://docs.brew.sh/Homebrew-on-Linux). It provides
a systemd user service without requiring a build from source.

First, install your distribution's `pcscd` and CCID driver and enable socket
activation. For example, on Debian and Ubuntu:

```
sudo apt install pcscd libccid pinentry-gnome3
sudo systemctl enable --now pcscd.socket
```

Your user needs permission to access `pcscd` (usually granted to active
local sessions) and a working `pinentry` in the service's `PATH`.
Homebrew's `pcsc-lite` must be `2.5.5_1` or later to use the system `pcscd`.

Run the following as your regular user:

```
brew install yubikey-agent
brew list --versions pcsc-lite # check for 2.5.5_1 or later
brew services start yubikey-agent
yubikey-agent -setup # generate new keys on the YubiKey
```

Add the following line to your `~/.bashrc` or `~/.zshrc` and restart the shell.

```
export SSH_AUTH_SOCK="$(brew --prefix)/var/run/yubikey-agent.sock"
```

#### NixOS / nixpkgs

On NixOS, add this to your `/etc/nixos/configuration.nix`:

```
services.yubikey-agent.enable = true;
```

This installs `yubikey-agent`, enables `pcscd`, starts `yubikey-agent` when you
log in, and sets `SSH_AUTH_SOCK`. The agent uses the pinentry of
`programs.gnupg.agent.pinentryPackage`.

On other systems using nix, you can also install from nixpkgs:

```
nix-env -iA nixpkgs.yubikey-agent
```

This installs the software but does *not* install a systemd unit.  You
will have to set up service management manually (see below).

#### Alpine

On Alpine Edge, `yubikey-agent` is in [the testing repository](https://pkgs.alpinelinux.org/packages?name=yubikey-agent&branch=edge).

```
apk add yubikey-agent
```

You will have to set up service management manually.

#### Other systemd-based Linux systems

On other systemd-based Linux systems, follow [the manual installation instructions](systemd.md).

Packaging contributions are very welcome.

### FreeBSD

Install the [`yubikey-agent` port](https://www.freshports.org/security/yubikey-agent/).

```
pkg install yubikey-agent
```

## Advanced topics

### Trying or choosing a specific key for a server

The agent always offers all key types to all servers, most compatible first.

If you need to test a new type before removing the old one, you can use

```
ssh -o PubkeyAcceptedAlgorithms=ssh-mldsa44-ed25519 example.com
```

Some servers identify an account by the first key that `ssh` offers.
To always offer them a specific key, generate a public key file for it
and add the following lines to `~/.ssh/config`.

```
yubikey-agent -setup | grep '^ssh-mldsa44-ed25519 ' > ~/.ssh/example.com.pub
```

```
Host example.com
    IdentityFile ~/.ssh/example.com.pub
    IdentitiesOnly yes
```

This also helps if you hit `MaxAuthTries` before the correct key is offered.

### Coexisting with other `ssh-agent`s

It's possible to configure `ssh-agent`s on a per-host basis.

For example to only use `yubikey-agent` when connecting to `example.com`, you'd add the following lines to `~/.ssh/config` instead of setting `SSH_AUTH_SOCK`.

```
Host example.com
    IdentityAgent /opt/homebrew/var/run/yubikey-agent.sock
```

To use `yubikey-agent` for all hosts but one, you'd add the following lines instead. In both cases, you can keep using `ssh-add` to interact with the main `ssh-agent`.

```
Host example.com
    IdentityAgent $SSH_AUTH_SOCK

Host *
    IdentityAgent /opt/homebrew/var/run/yubikey-agent.sock
```

### Conflicts with `gpg-agent`

`yubikey-agent` keeps a shared connection to the YubiKey so the PIN stays
cached, and only takes brief transactions. Programs that also connect in shared
mode, like YubiKey Manager, can use the YubiKey while the agent is running.

Programs that connect exclusively can't. By default, that includes `gpg-agent`.

If you need `yubikey-agent` to release the YubiKey, send it a SIGHUP or use
`ssh-add -D`. It will connect again at the next request.

Likewise, you might have to kill `gpg-agent` after use for it to release its own lock.

### Changing PIN and PUK

Use YubiKey Manager to change the PIN and PUK.

`yubikey-agent -setup` sets the PUK to the same value as the PIN.

```
ykman piv access change-pin
ykman piv access change-puk
```

### Unblocking the PIN with the PUK

If the wrong PIN is entered three times in a row, YubiKey Manager can be used to unlock it.

`yubikey-agent -setup` sets the PUK to the same value as the PIN.

```
ykman piv access unblock-pin
```

If the PUK is also entered incorrectly three times, the key is permanently irrecoverable. The YubiKey PIV applet can be reset with `yubikey-agent --setup --really-delete-all-piv-keys`.

### Manual setup and technical details

`yubikey-agent` only officially supports YubiKeys set up with `yubikey-agent -setup`.

In practice, any PIV token with an RSA, ECDSA, or Ed25519 key and certificate in the Authentication slot should work, with any PIN and touch policy. Simply skip the setup step and use `ssh-add -L` to view the public key.

`yubikey-agent -setup` generates a random Management Key and [stores it in PIN-protected metadata](https://pkg.go.dev/github.com/go-piv/piv-go/piv?tab=doc#YubiKey.SetMetadata).
