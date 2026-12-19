# yubikey-agent

yubikey-agent is a seamless ssh-agent for YubiKeys, with flexible and opinionated post-quantum support.

* **Easy to use.** A one-command setup, one environment variable, and it just runs in the background.
* **Indestructible.** Tolerates unplugging, sleep, and suspend. Never needs restarting.
* **Compatible.** Provides multiple public keys to work with all services and servers.
* **Secure.** The best post-quantum security for each YubiKey and server combination. The key (or part of it) is generated on the YubiKey and can't be extracted. Every session requires the PIN, every login requires a touch. Setup takes care of PUK and management key. We choose key types for you based on security and compatibility.

Written in pure Go, it's based on [github.com/go-piv/piv-go](https://github.com/go-piv/piv-go) and [golang.org/x/crypto/ssh](https://golang.org/x/crypto/ssh).

![](https://user-images.githubusercontent.com/1225294/81489747-63a03b00-9247-11ea-923a-b7434bcf7fd1.png)

## Post-quantum keys and avoiding 256-bit elliptic curves

Starting in `yubikey-agent` v0.2.0, `yubikey-agent -setup` generates a ladder of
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
> Your old key will stay around, although you should replace it.
> (See below for commands to test the new one before removing the old key.)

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
yubikey-agent -setup # generate a new key on the YubiKey
```

Then add the following line to your `~/.zshrc` and restart the shell.

```
export SSH_AUTH_SOCK="$(brew --prefix)/var/run/yubikey-agent.sock"
```

### Linux

#### Arch

On Arch, use [the `yubikey-agent` package](https://aur.archlinux.org/packages/yubikey-agent/) from the AUR.

```
git clone https://aur.archlinux.org/yubikey-agent.git
cd yubikey-agent && makepkg -si

systemctl daemon-reload --user
sudo systemctl enable --now pcscd.socket
systemctl --user enable --now yubikey-agent

export SSH_AUTH_SOCK="${XDG_RUNTIME_DIR}/yubikey-agent/yubikey-agent.sock"
```

#### NixOS / nixpkgs

On NixOS unstable and 20.09 (unreleased at time of writing), you can
add this to your `/etc/nixos/configuration.nix`:

```
services.yubikey-agent.enable = true;
```

This installs `yubikey-agent` and sets up a systemd unit to start
yubikey-agent for you.

On other systems using nix, you can also install from nixpkgs:

```
nix-env -iA nixpkgs.yubikey-agent
```

This installs the software but does *not* install a systemd unit.  You
will have to set up service management manually (see below).

#### Other systemd-based Linux systems

On other systemd-based Linux systems, follow [the manual installation instructions](systemd.md).

Packaging contributions are very welcome.

### FreeBSD

Install the [`yubikey-agent` port](https://svnweb.freebsd.org/ports/head/security/yubikey-agent/).

### Windows

Windows support is currently WIP.

## Advanced topics

### Coexisting with other `ssh-agent`s

It's possible to configure `ssh-agent`s on a per-host basis.

For example to only use `yubikey-agent` when connecting to `example.com`, you'd add the following lines to `~/.ssh/config` instead of setting `SSH_AUTH_SOCK`.

```
Host example.com
    IdentityAgent /usr/local/var/run/yubikey-agent.sock
```

To use `yubikey-agent` for all hosts but one, you'd add the following lines instead. In both cases, you can keep using `ssh-add` to interact with the main `ssh-agent`.

```
Host example.com
    IdentityAgent $SSH_AUTH_SOCK

Host *
    IdentityAgent /usr/local/var/run/yubikey-agent.sock
```

### Conflicts with `gpg-agent` and Yubikey Manager

`yubikey-agent` takes a persistent transaction so the YubiKey will cache the PIN after first use. Unfortunately, this makes the YubiKey PIV and PGP applets unavailable to any other applications, like `gpg-agent` and Yubikey Manager. Our upstream [is investigating solutions to this annoyance](https://github.com/go-piv/piv-go/issues/47).

If you need `yubikey-agent` to release its lock on the YubiKey, send it a hangup signal or use `ssh-add`'s "delete all identities" flag. Likewise, you might have to kill `gpg-agent` after use for it to release its own lock.

```
ssh-add -D
```

This does not affect the FIDO2 functionality.

### Changing PIN and PUK

Use YubiKey Manager to change the PIN and PUK.

`yubikey-agent -setup` sets the PUK to the same value as the PIN.

```
killall -HUP yubikey-agent
ykman piv access change-pin
ykman piv access change-puk
```

### Unblocking the PIN with the PUK

If the wrong PIN is entered incorrectly three times in a row, YubiKey Manager can be used to unlock it.

`yubikey-agent -setup` sets the PUK to the same value as the PIN.

```
ykman piv access unblock-pin
```

If the PUK is also entered incorrectly three times, the key is permanently irrecoverable. The YubiKey PIV applet can be reset with `yubikey-agent --setup --really-delete-all-piv-keys`.

### Manual setup and technical details

`yubikey-agent` only officially supports YubiKeys set up with `yubikey-agent -setup`.

In practice, any PIV token with an RSA or ECDSA P-256 key and certificate in the Authentication slot should work, with any PIN and touch policy. Simply skip the setup step and use `ssh-add -L` to view the public key.

`yubikey-agent -setup` generates a random Management Key and [stores it in PIN-protected metadata](https://pkg.go.dev/github.com/go-piv/piv-go/piv?tab=doc#YubiKey.SetMetadata).
