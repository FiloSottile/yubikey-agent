# Manual Linux setup with systemd

Note: this is usually only necessary in case your distribution doesn't already
provide a yubikey-agent as a package.

Refer to [the README](README.md) for a list of distributions providing packages.

First, install Go, a C compiler, `pkg-config`, and the PC/SC Lite development files
(`libpcsclite-dev` on Debian and Ubuntu, `pcsc-lite-devel` on Fedora, `pcsclite` on Arch).
Then build `yubikey-agent` and place it in `$PATH`.

```text
$ git clone https://filippo.io/yubikey-agent && cd yubikey-agent
$ go build && sudo cp yubikey-agent /usr/local/bin/
```

Make sure you have a `pinentry` program that works for you (terminal-based or graphical) in `$PATH`.

Use `yubikey-agent -setup` to generate new keys on the YubiKey.

```text
$ yubikey-agent -setup
```

Then, create a systemd user service at `~/.config/systemd/user/yubikey-agent.service`
with the contents of [yubikey-agent.service](contrib/systemd/user/yubikey-agent.service).

Depending on your distribution (`systemd <=239` or no user namespace support),
you might need to edit the `ExecStart=` line and some of the sandboxing
options.

Refresh systemd, make sure that the PC/SC daemon is available, and start the yubikey-agent.

```text
$ systemctl daemon-reload --user
$ sudo systemctl enable --now pcscd.socket
$ systemctl --user enable --now yubikey-agent
```

Finally, add the following line to your shell profile and restart it.

```
export SSH_AUTH_SOCK="${XDG_RUNTIME_DIR}/yubikey-agent/yubikey-agent.sock"
```

(If the PIN prompt fails with an `isatty` or `Inappropriate ioctl for device`
error, make sure you have a graphical `pinentry`, and run
`systemctl --user import-environment DISPLAY WAYLAND_DISPLAY XAUTHORITY`
when your desktop starts.)
