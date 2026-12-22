#!/bin/bash
# Install a scoped, local APT trust configuration. No downloads or package actions.
set -euo pipefail
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
fail() { printf 'xr-bootstrap: %s\n' "$*" >&2; exit 1; }
remove=false
if [[ ${1:-} == --remove ]]; then
    [[ $# == 3 ]] || fail '用法：bash bootstrap.sh --remove BASE CHANNEL'
    remove=true
    shift
else
    [[ $# == 4 ]] || fail '用法：bash bootstrap.sh BASE CHANNEL KEYFILE KEY_SHA256'
    keyfile=$3
    wanted=${4,,}
    [[ $wanted =~ ^[0-9a-f]{64}$ ]] || fail '需要预先核准的 64 位十六进制密钥环 SHA-256'
fi
base=$1
channel=$2
case "$base" in
    https://software.xiao-r.com/apt) ;;
    http://127.0.0.1:18080/apt)
        [[ -f /.dockerenv || -f /run/.containerenv ]] || fail '回环地址只供隔离容器演练' ;;
    *) fail '不支持的 BASE，请核对协议、域名、端口和路径，末尾不加斜杠' ;;
esac
[[ $channel == stable || $channel == testing ]] || fail '请明确选择 stable 或 testing'
(( EUID == 0 )) || fail '请使用 root 权限写入系统 APT 配置'
[[ -r /etc/os-release ]] || fail '缺少系统版本信息'
. /etc/os-release
case "${ID:-}/${VERSION_CODENAME:-}" in
    debian/bullseye|ubuntu/noble|ubuntu/resolute) ;;
    *) fail '只支持 Debian bullseye 和 Ubuntu noble、resolute' ;;
esac
[[ $(dpkg --print-architecture) == arm64 ]] || fail '只支持 arm64'

digest() { local value; value=$(sha256sum < "$1") || return 1; printf '%s' "${value%% *}"; }
if ! $remove; then
    [[ -f $keyfile && ! -L $keyfile && -s $keyfile ]] || fail '请提供本地二进制公钥环文件'
    [[ $(digest "$keyfile") == "$wanted" ]] || fail '密钥环 SHA-256 与核准值不符'
    # A binary OpenPGP export starts with a public-key packet, not ASCII armor or a keybox.
    case "$(od -An -N1 -tx1 < "$keyfile" | tr -d ' ')" in
        98|99|9a|c6) ;;
        *) fail '请使用 gpg --export 导出的二进制公钥环' ;;
    esac
fi

sources=/etc/apt/sources.list.d
rings=/etc/apt/keyrings
list=$sources/xr-robot.list
prefix=$rings/xr-robot-
marker='# xr-release bootstrap v1 SHA256 '
uri=$base/$channel/$ID
render() {
    printf '%s%s\n' "$marker" "$1"
    printf 'deb [arch=arm64 signed-by=%s%s.gpg] %s %s main\n' \
        "$prefix" "$1" "$uri" "$VERSION_CODENAME"
}
check_ring() {
    local file=$prefix$1.gpg
    [[ ! -L $file ]] || fail "拒绝操作符号链接 $file"
    if [[ -e $file ]]; then
        [[ -f $file && $(digest "$file") == "$1" ]] || fail "已有密钥环异常，请人工核对 $file"
    fi
}

[[ -d $sources && ! -L $sources && ! -L $rings && ! -L $list ]] || fail 'APT 目录或源路径异常'
exec 9< "$sources"
flock -w 10 9 || fail '另一个初始化进程正在运行'
old=''
if [[ -e $list ]]; then
    [[ -f $list ]] || fail "拒绝覆盖 $list"
    IFS= read -r header < "$list" || fail "请检查已有文件 $list"
    old=${header#"$marker"}
    [[ $old =~ ^[0-9a-f]{64}$ ]] && cmp -s "$list" <(render "$old") ||
        fail '当前源由其他人维护、已被编辑或目标不同。切换前请先按原地址和渠道移除'
    check_ring "$old"
elif $remove; then
    printf '未找到自管源，无需移除。\n'
    exit 0
fi

# A separate source may share this endpoint or key. Never overwrite or orphan it.
for other in /etc/apt/sources.list "$sources"/*.list "$sources"/*.sources; do
    [[ $other != "$list" && -f $other ]] || continue
    if grep -Eq '^[^#]*(software\.xiao-r\.com/apt|127\.0\.0\.1:18080/apt|/etc/apt/keyrings/xr-robot-)' "$other"; then
        fail "已有独立配置引用同一软件源或密钥，请先核对 $other"
    else
        [[ $? == 1 ]] || fail "无法检查 $other"
    fi
done
if $remove; then
    rm -- "$list"
    rm -f -- "$prefix$old.gpg"
    printf '已移除自管源和对应密钥环。未卸载任何软件包。\n'
    exit 0
fi

check_ring "$wanted"
ring=$prefix$wanted.gpg
if [[ $old == "$wanted" && -f $ring ]]; then
    printf 'APT 配置已匹配，无需更改。\n'
    exit 0
fi
[[ -d $rings ]] || mkdir -m 0755 "$rings"
tmpkey=''
tmplist=''
cleanup() {
    if [[ -n $tmpkey ]]; then rm -f -- "$tmpkey"; fi
    if [[ -n $tmplist ]]; then rm -f -- "$tmplist"; fi
}
trap cleanup EXIT
tmplist=$(mktemp "$sources/.xr-robot.XXXXXX")
render "$wanted" > "$tmplist"
chmod 0644 "$tmplist"
if [[ ! -f $ring ]]; then
    tmpkey=$(mktemp "$rings/.xr-robot.XXXXXX")
    cat < "$keyfile" > "$tmpkey"
    [[ $(digest "$tmpkey") == "$wanted" ]] || fail '复制过程中密钥环发生变化'
    chmod 0644 "$tmpkey"
    mv -T -- "$tmpkey" "$ring"
fi
# The active list changes in one rename, only after its key exists.
mv -T -- "$tmplist" "$list"
if [[ -n $old && $old != "$wanted" ]]; then rm -f -- "$prefix$old.gpg"; fi
printf '已配置 %s %s main。尚未刷新软件源，请另行验证。\n' "$uri" "$VERSION_CODENAME"
