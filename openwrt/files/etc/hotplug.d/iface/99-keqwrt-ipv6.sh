if [ -f /etc/keqwrt/ipv6_disabled ]; then
	case "$ACTION" in
		ifup|ifupdate) /usr/libexec/keqwrt/ipv6.sh reapply ;;
	esac
fi
