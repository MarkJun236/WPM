<p align="center"><img src="docs/icon.png" width="112" alt="WPM 图标"></p>

# WPM — Windows Port Management

查看 Windows 上每个监听端口到底对谁开放,并一键把端口限制为只允许指定 IP 访问。

WPM 读取本机的监听端口和 Windows 防火墙规则,算出每个端口的实际暴露情况(开放 / 受限 / 已阻止 / 仅本机),并能为任意端口设置来源白名单。提供桌面程序 `wpm-gui.exe` 和命令行 `wpm.exe`,都是单个 exe,无需安装。

![端口列表](docs/screenshot-list.png)

> 截图中的数据均为示例数据。

## 功能

- **端口暴露检查**:列出所有 TCP 监听端口和 UDP 端口,以及对应的进程、PID 和 Windows 服务。
- **按规则给出判定**:结合当前生效的防火墙配置文件(域 / 专用 / 公用)、默认入站策略和全部入站规则,判断每个端口是开放、受限、已阻止还是仅本机,并列出判定依据的规则。
- **拿不准就明说**:规则里有 WPM 无法核实的条件(用户授权、接口类型等)或读不到进程路径时,结果标为“待确认”,不会假装确定。
- **防火墙关闭时的预判**:防火墙关着的时候,额外给出“按现有规则,启用后会怎样”,方便在远程启用防火墙前确认不会把自己锁在外面。
- **端口白名单**:为某个端口指定允许的来源(单个 IP、CIDR 网段、起止范围,支持 IPv6),名单以外的来源全部阻止。
- **防误锁**:应用前先预览;应用后需在 120 秒内确认,否则自动回滚。

## 防误锁设计

远程改防火墙最怕把自己关在门外,WPM 为此做了几层保护:

1. **先预览,后应用**:命令行默认只预演,加 `-apply` 才真正写入;桌面程序必须先点“预览”才能“应用”。
2. **检查当前连接**:预览时列出正连着该端口的来源,并标出谁不在名单内。有名单外的连接时默认拒绝执行,需要显式确认。
3. **限时确认,超时回滚**:规则生效后有 120 秒确认时间。请从名单内的机器**新开一个连接**验证,确认能连上再保留;超时、取消、按 Ctrl+C 或关闭窗口都会自动恢复到修改前的状态。
4. **倒计时在后端运行**:即使界面卡死或远程会话断开,回滚仍会执行。

| 设置白名单 | 等待确认 |
| --- | --- |
| ![设置白名单](docs/screenshot-whitelist.png) | ![等待确认](docs/screenshot-confirm.png) |

## 下载

到 [Releases](https://github.com/MarkJun236/WPM/releases) 页面下载:

- `wpm-gui.exe`:桌面程序
- `wpm.exe`:命令行

两个都是独立的单文件程序,按需下载其一即可。exe 没有代码签名,首次运行时 Windows SmartScreen 可能会提示“未知发布者”。

## 使用

需要 Windows 10 或更高版本。查看端口不需要管理员权限,但部分系统进程的信息会读不到;修改防火墙必须以管理员身份运行。

### 桌面程序

双击 `wpm-gui.exe`(会请求管理员权限)。在列表里找到端口,点“设置白名单”,填入允许的来源,预览后应用,再在倒计时内点“保留”。

桌面程序依赖 WebView2 运行时,Windows 11 和较新的 Windows 10 已自带。

### 命令行

```bat
:: 检查所有端口的暴露情况(只读)
wpm.exe

:: 只看开放和受限的端口
wpm.exe -exposed

:: 输出 JSON
wpm.exe -json > wpm.json

:: 查看某些端口命中了哪些规则
wpm.exe -explain 3389,445

:: 预演: 只允许这些来源访问 3389(不做任何修改)
wpm.exe allow -port 3389 -from 203.0.113.5,198.51.100.0/24

:: 真正写入,并在 120 秒内输入 yes 确认
wpm.exe allow -port 3389 -from 203.0.113.5,198.51.100.0/24 -apply

:: 列出 WPM 创建的规则
wpm.exe rules

:: 删除某个端口的白名单
wpm.exe remove -port 3389 -apply
```

`allow` 的其他选项:

| 选项 | 说明 |
| --- | --- |
| `-proto tcp\|udp` | 协议,默认 `tcp` |
| `-enable-firewall` | 同时启用当前生效配置文件的防火墙 |
| `-timeout 秒数` | 等待确认的时间,默认 120,最少 30 |
| `-force` | 即使当前有连接来自名单之外也继续 |

## 工作原理

**检查**是只读的:通过系统 API 枚举监听套接字和所属进程、服务,从注册表读取防火墙规则(包括组策略下发的规则),再按 Windows 防火墙的求值顺序计算每个端口的结果——阻止规则优先于允许规则,没有匹配的允许规则时走默认入站策略。

**白名单**由两条入站规则组成,放在防火墙分组 `WPM` 里:

- `WPM-<协议>-<端口>-allow`:允许名单内的来源;
- `WPM-<协议>-<端口>-block`:阻止名单以外的所有地址。

之所以需要阻止规则,是因为系统往往已有一条对任意来源放行的规则(例如“远程桌面”)。只加一条允许规则不会收紧任何东西;而阻止规则优先级更高,能盖住这些更宽的放行规则。WPM 不修改也不删除任何已有规则,移除白名单后端口即恢复原状。

这些规则是普通的 Windows 防火墙规则,也可以在“高级安全 Windows 防火墙”里查看和手动删除。

## 局限

- 判定只反映**本机防火墙**。端口在公网是否可达,还取决于路由器 NAT、云厂商安全组等上游设备。
- 防火墙受组策略管理时,本地规则可能不生效,WPM 会给出提示。
- 当前连接检查只支持 TCP。
- 应用包(UWP)专属规则和带信任元组的规则不适用于普通监听端口,分析时会排除。
- 界面和输出目前只有简体中文。

## 从源码构建

需要 Go 1.26 或更高版本。可以在任何系统上交叉编译:

```bash
# 测试(核心分析逻辑与平台无关)
go test ./...

# 命令行
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/wpm.exe ./cmd/wpm

# 桌面程序: 先生成带管理员权限清单的资源文件,再用 Wails 的构建标签编译
(cd cmd/wpm-gui && go run github.com/tc-hib/go-winres@v0.3.3 make --in winres/winres.json --arch amd64)
GOOS=windows GOARCH=amd64 go build -trimpath -tags desktop,production \
  -ldflags "-s -w -H windowsgui" -o dist/wpm-gui.exe ./cmd/wpm-gui
```

`scripts/build-remote.sh` 是另一种方式:把源码同步到一台装有 Docker 的远程主机,在 Go 容器里完成检查、测试和编译,再把 exe 拉回本地。使用前设置 `WPM_BUILD_HOST`(SSH 主机名),或写在不入库的 `scripts/build.local.env` 里。

## 项目结构

```
cmd/wpm          命令行
cmd/wpm-gui      桌面程序(Wails + 单文件前端)
internal/core    与平台无关的模型和暴露分析,含测试
internal/winports  枚举监听端口、进程和服务
internal/winfw   读取和写入 Windows 防火墙
internal/engine  命令行与桌面程序共用的操作层
```

## 免责声明

WPM 会修改 Windows 防火墙规则。请先在可以本地登录的机器上试用,并在远程操作时保留一条备用的访问途径。

## 许可证

[MIT](LICENSE)
