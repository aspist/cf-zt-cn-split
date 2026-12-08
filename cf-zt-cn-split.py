import requests
import os
import re

CF_API_TOKEN = os.getenv("CF_API_TOKEN")
ACCOUNT_ID   = os.getenv("CF_ACCOUNT_ID")
PROFILE_ID   = os.getenv("CF_PROFILE_ID", "")
MODE         = os.getenv("MODE", "exclude")  # exclude=CN直连 | include=只有CN走WARP
ALLOWED_MODES = {"exclude", "include"}

if not all([CF_API_TOKEN, ACCOUNT_ID]):
    raise ValueError("缺少环境变量！请在 GitHub Secrets 设置 CF_API_TOKEN、CF_ACCOUNT_ID")

if MODE not in ALLOWED_MODES:
    raise ValueError(f"非法 MODE: {MODE}，只允许 {'/'.join(sorted(ALLOWED_MODES))}")

HEADERS = {
    "Authorization": f"Bearer {CF_API_TOKEN}",
    "Content-Type": "application/json"
}

MAX_RULES       = 4000
TARGET_DOMAIN_N = 0  # 期望域名条数，剩余配额给 IP

# 合法域名正则：只保留标准域名格式，过滤脏数据
VALID_DOMAIN_RE = re.compile(r'^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$')

# 域名：Loyalsoldier 精选直连域名
DOMAIN_URL = "https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/direct.txt"

# IP：GeoIP2-CN
IP_URL = "https://raw.githubusercontent.com/soffchen/GeoIP2-CN/release/CN-ip-cidr.txt"

# 每次同步都永久保留的附加段(不随数据源变化被冲掉)
# = Cloudflare 官方 Default profile 的标准系统保留段
# 不加这些, 每周全量覆盖后 10/8、192.168/16 等私网段会重新进 WARP 隧道
FIXED_EXCLUDE = [
    "10.0.0.0/8",          # RFC1918 私网
    "100.64.0.0/10",       # CGNAT / WARP 设备虚拟网段
    "169.254.0.0/16",      # 链路本地
    "172.16.0.0/12",       # RFC1918 私网
    "192.0.0.0/24",        # 系统保留
    "192.168.0.0/16",      # RFC1918 私网
    "224.0.0.0/24",        # 多播保留
    "240.0.0.0/4",         # 保留段
    "255.255.255.255/32",  # 受限广播
    "fe80::/10",           # IPv6 链路本地
    "fd00::/8",            # IPv6 私网 (ULA)
    "ff01::/16",           # IPv6 节点本地多播
    "ff02::/16",           # IPv6 链路本地多播
    "ff03::/16",           # IPv6 子网本地多播
    "ff04::/16",           # IPv6 管理本地多播
    "ff05::/16",           # IPv6 站点本地多播
    # --- CN IPv6 大段 (前缀 <= /24, 从 APNIC 聚合, 25 条) ---
    "240e::/18",           # 中国移动
    "2408:8000::/20",
    "2409:1000::/20",
    "2409:6000::/20",
    "2409:8000::/20",
    "240a:a000::/20",
    "240a:c000::/20",
    "240b:6000::/20",
    "240c:c000::/20",
    "2409:2000::/21",
    "240a:4000::/21",
    "240a:8000::/21",
    "240b:8000::/21",
    "240c:8000::/21",
    "240d:4000::/21",
    "2408:4000::/22",
    "240b:2000::/22",
    "240c:4000::/22",
    "2408:6000::/24",
    "240a:2000::/24",
    "240a:6000::/24",
    "240d:8000::/24",
    "240f:4000::/24",
    "240f:8000::/24",
    "240f:c000::/24",
]

# 备用 IP 数据源
# IPdeny aggregated (~2200 条):
#   https://www.ipdeny.com/ipblocks/data/aggregated/cn-aggregated.zone
# metowolf/iplist (~1700 条):
#   https://raw.githubusercontent.com/metowolf/iplist/master/data/special/china.txt


def get_cn_cidrs():
    """从GeoIP2-CN 拉取聚合的 CN CIDR 列表"""
    r = requests.get(IP_URL, timeout=30)
    r.raise_for_status()
    cidrs = [line.strip() for line in r.text.splitlines() if line.strip() and not line.startswith('#')]
    print(f"   IP 数据源获取到 {len(cidrs)} 条 CIDR")
    return cidrs


def get_cn_domains():
    """从 Loyalsoldier/surge-rules 拉取精选 CN 直连域名列表，过滤非法格式"""
    r = requests.get(DOMAIN_URL, timeout=30)
    r.raise_for_status()
    domains = []
    for line in r.text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        # 兼容 DOMAIN-SUFFIX,xxx 格式
        if line.startswith('DOMAIN-SUFFIX,'):
            line = line.replace('DOMAIN-SUFFIX,', '').strip()
        # 去掉前导点（如 .baidu.com → baidu.com）
        line = line.lstrip('.')
        # 只保留合法域名格式，过滤脏数据
        if line and VALID_DOMAIN_RE.match(line):
            domains.append(f"*.{line}")
    unique = list(set(domains))
    print(f"   域名数据源获取到 {len(unique)} 条域名（已过滤非法格式）")
    return unique


def update_split_tunnels(cidrs, domains):
    # 合并永久保留段(在数据源之后、去重, 避免 CN IP 段将来收录这些段后重复)
    cidrs = list(dict.fromkeys(list(cidrs) + FIXED_EXCLUDE))

    # 动态分配配额：域名取 TARGET_DOMAIN_N 条，剩余给 IP
    max_domains = min(TARGET_DOMAIN_N, len(domains))
    max_ips     = min(MAX_RULES - max_domains, len(cidrs))

    # 域名规则在前（DNS 层优先命中），IP 规则在后（网络层兜底）
    domain_entries = [{"host":    d,    "description": "CN Domain"} for d    in domains[:max_domains]]
    ip_entries     = [{"address": cidr, "description": "CN IP"}     for cidr in cidrs[:max_ips]]
    routes = domain_entries + ip_entries

    print(f"   域名规则：{len(domain_entries)} 条 | IP 规则：{len(ip_entries)} 条 | 合计：{len(routes)} 条")

    if len(routes) > MAX_RULES:
        print(f"⚠️  规则总数超出限制，已截断至 {MAX_RULES} 条")
        routes = routes[:MAX_RULES]

    if PROFILE_ID:
        url = f"https://api.cloudflare.com/client/v4/accounts/{ACCOUNT_ID}/devices/policy/{PROFILE_ID}/{MODE}"
    else:
        url = f"https://api.cloudflare.com/client/v4/accounts/{ACCOUNT_ID}/devices/policy/{MODE}"

    # 必须设超时：Cloudflare API 一旦挂起，作业会一直挂到 6 小时上限，
    # 而 concurrency 组会连带堵住后续定时运行与保活作业
    resp = requests.put(url, json=routes, headers=HEADERS, timeout=(10, 60))

    # Cloudflare v4 的响应信封：HTTP 200 也可能带 success:false，
    # 只看状态码会把失败误报成「同步成功」
    ok = resp.status_code in (200, 204)
    body = {}
    if resp.status_code == 200:
        try:
            body = resp.json()
        except ValueError:
            ok = False
        if body.get("success") is False:
            ok = False

    if ok:
        print(f"✅ 同步成功！{len(routes)} 条路由 | Mode: {MODE}")
    else:
        print(f"❌ 失败 {resp.status_code}: Cloudflare API 请求未成功")
        if body.get("errors"):
            print(f"   错误详情：{body.get('errors')}")
        resp.raise_for_status()
        # 2xx + success:false 时 raise_for_status 不会抛错，必须显式非零退出
        raise SystemExit(1)


if __name__ == "__main__":
    print("🔄 拉取最新 CN geo 数据...")
    cidrs   = get_cn_cidrs()
    domains = get_cn_domains()
    update_split_tunnels(cidrs, domains)
