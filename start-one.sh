#!/bin/sh

if ! command -v adb >/dev/null 2>&1; then
    echo "错误：未找到 adb，请先执行apk add android-tools \n apt install android-tools"
    exit 1
fi

# 输入 IP
printf "设备 IP: "
read -r IP

if [ -z "$IP" ]; then
    echo "Error：IP 不能为空"
    exit 1
fi

# 输入端口（可留空，默认 5555）
printf "请输入端口（默认 5555，直接回车即可）: "
read -r PORT

if [ -z "$PORT" ]; then
    PORT=5555
fi

# 简单校验端口范围
case "$PORT" in
    *[!0-9]*)
        echo "Error：端口必须是数字"
        exit 1
        ;;
esac

if [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
    echo "Error：端口范围 1-65535"
    exit 1
fi

ADDR="$IP:$PORT"
echo "Connect to $ADDR ..."
# 执行连接
adb connect "$ADDR"

adb install Treble.apk
adb install shizuku.apk
python3 jdwp_socket.py 'id'
python3 jdwp_shi.py

adb disconnect "$ADDR"
