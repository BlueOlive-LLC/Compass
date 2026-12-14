#!/bin/sh
# phase4's startup code (Phase4DBNAllianceWebAppListener) always uses the DBNAlliance Pilot CA, both to check
# the gateway's own AP certificate and to check senders on receipt ("TODO pick the right CA here" upstream).
# With a production certificate the gateway would refuse to start. This makes it use CompassTrust, which picks
# the CA by dbnalliance.stage. Fails the build if the expected line is not found (e.g. after a phase4 upgrade).
set -e
LISTENER="$1"
grep -q "CompassTrust.apCAChecker" "$LISTENER" && exit 0
grep -q "TrustedCAChecker aAPCAChecker = DBNAllianceTrustStores.Config2023.PILOT_CA;" "$LISTENER" || {
  echo "patch-listener.sh: expected PILOT_CA line not found in $LISTENER" >&2
  exit 1
}
sed -i 's#TrustedCAChecker aAPCAChecker = DBNAllianceTrustStores.Config2023.PILOT_CA;#TrustedCAChecker aAPCAChecker = com.compass.gateway.CompassTrust.apCAChecker ();#' "$LISTENER"
grep -q "CompassTrust.apCAChecker" "$LISTENER"
