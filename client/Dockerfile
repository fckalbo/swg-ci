FROM debian:bookworm-slim

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        jq \
        iputils-ping \
        dnsutils \
        python3 \
        python3-pip \
        openssl \
        firefox-esr \
        xvfb \
        fluxbox \
        x11vnc \
        novnc \
        websockify \
        dbus-x11 \
        fonts-dejavu-core \
    && pip3 install --no-cache-dir --break-system-packages PyJWT cryptography playwright \
    && playwright install firefox \
    && playwright install-deps firefox \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/swg-client

COPY client/entrypoint.sh /entrypoint.sh
COPY client/pilot-client-test.sh /usr/local/bin/pilot-client-test
COPY client/configure-firefox.sh /opt/swg-client/configure-firefox.sh
COPY client/start-desktop.sh /opt/swg-client/start-desktop.sh
COPY client/policies.json /usr/lib/firefox-esr/distribution/policies.json
COPY scripts/archive/delivery-audit/browser_proxy_media_validation.py /opt/swg-client/browser_proxy_media_validation.py
COPY client/playwright-policies.json /opt/swg-client/playwright-policies.json
COPY config/pilot-proxy-docker.pac /opt/swg-client/pilot-proxy-docker.pac.template

RUN chmod +x /entrypoint.sh /usr/local/bin/pilot-client-test \
    /opt/swg-client/configure-firefox.sh /opt/swg-client/start-desktop.sh \
    /opt/swg-client/browser_proxy_media_validation.py \
    && ln -sf /opt/swg-client/browser_proxy_media_validation.py /usr/local/bin/browser-proxy-media-validation \
    && mkdir -p /opt/swg-client/firefox-profile /test_results/browser_screenshots

ENV SWG_PROXY=http://swg-haproxy:80 \
    SWG_CA=/certs/ca.crt \
    SWG_JWT_PRIVATE_KEY=/jwt/private.pem \
    SWG_JWT_PUBLIC_KEY=/jwt/public.pem \
    PLAYWRIGHT_FIREFOX_POLICIES=/opt/swg-client/playwright-policies.json \
    NO_PROXY=localhost,127.0.0.1,swg-haproxy,swg-envoy,swg-sidecar,swg-sidecar-a,swg-sidecar-b \
    NOVNC_PORT=6080 \
    DISPLAY=:99

EXPOSE 6080

ENTRYPOINT ["/entrypoint.sh"]
CMD ["sleep", "infinity"]
