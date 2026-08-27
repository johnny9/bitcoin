Sample configuration files for:
```
systemd: bitcoind.service
         utreexo-metrics.service
Upstart: bitcoind.conf
OpenRC:  bitcoind.openrc
         bitcoind.openrcconf
CentOS:  bitcoind.init
macOS:   org.bitcoin.bitcoind.plist
```
have been made available to assist packagers in creating node packages here.

The optional `utreexo-metrics.service` also requires the recorder from
`contrib/utreexo/utreexo_metrics.py` to be installed at the path named by its
`ExecStart`. Its executable, datadir, output, and sampling interval are example
values and should be adjusted with a systemd drop-in for the local installation.

See [doc/init.md](../../doc/init.md) for more information.
