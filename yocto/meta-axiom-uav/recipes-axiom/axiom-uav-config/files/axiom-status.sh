# Axiom OS — posture summary on interactive logins (fail-soft by construction:
# every command inside axiom-status is guarded; never block a login shell).
case $- in
    *i*) [ -t 1 ] && [ -x /usr/bin/axiom-status ] && /usr/bin/axiom-status ;;
esac
