# The official 3.2.4 image with the start script of the 3.2.3 image. The script of
# 3.2.4 loads a subscription with zero VPN connections on first start (measured
# 2026-12-11: `sacli LicUsage` goes from [0,2] to [0,0] within two minutes), and the
# traffic tests need the two connections of an unlicensed server.
FROM openvpn/openvpn-as:3.2.4-f3c295a7-Ubuntu26
COPY --from=openvpn/openvpn-as:3.2.3-8444f22d-Ubuntu26 /docker-entrypoint.sh /
