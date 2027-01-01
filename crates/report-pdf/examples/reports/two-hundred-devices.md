---
hosts: 201
---
## 🟡 Use with caution

### Your network at a glance

```mermaid
graph TD
    YOU["demo-laptop<br/>192.0.0.2"] --> GW["Router<br/>192.0.0.1"]
    D1["device-001<br/>192.0.0.3"]
    GW --- D1
    D2["device-002<br/>192.0.0.4"]
    GW --- D2
    D3["device-003<br/>192.0.0.5"]
    GW --- D3
    D4["device-004<br/>192.0.0.6"]
    GW --- D4
    D5["device-005<br/>192.0.0.7"]
    GW --- D5
    D6["device-006<br/>192.0.0.8"]
    GW --- D6
    D7["device-007<br/>192.0.0.9"]
    GW --- D7
    D8["device-008<br/>192.0.0.10"]
    GW --- D8
    D9["device-009<br/>192.0.0.11"]
    GW --- D9
    D10["device-010<br/>192.0.0.12"]
    GW --- D10
    D11["device-011<br/>192.0.0.13"]
    GW --- D11
    D12["device-012<br/>192.0.0.14"]
    GW --- D12
    D13["device-013<br/>192.0.0.15"]
    GW --- D13
    D14["device-014<br/>192.0.0.16"]
    GW --- D14
    D15["device-015<br/>192.0.0.17"]
    GW --- D15
    D16["device-016<br/>192.0.0.18"]
    GW --- D16
    D17["device-017<br/>192.0.0.19"]
    GW --- D17
    D18["device-018<br/>192.0.0.20"]
    GW --- D18
    D19["device-019<br/>192.0.0.21"]
    GW --- D19
    D20["device-020<br/>192.0.0.22"]
    GW --- D20
    D21["device-021<br/>192.0.0.23"]
    GW --- D21
    D22["device-022<br/>192.0.0.24"]
    GW --- D22
    D23["device-023<br/>192.0.0.25"]
    GW --- D23
    D24["device-024<br/>192.0.0.26"]
    GW --- D24
    D25["device-025<br/>192.0.0.27"]
    GW --- D25
    D26["device-026<br/>192.0.0.28"]
    GW --- D26
    D27["device-027<br/>192.0.0.29"]
    GW --- D27
    D28["device-028<br/>192.0.0.30"]
    GW --- D28
    D29["device-029<br/>192.0.0.31"]
    GW --- D29
    D30["device-030<br/>192.0.0.32"]
    GW --- D30
    D31["device-031<br/>192.0.0.33"]
    GW --- D31
    D32["device-032<br/>192.0.0.34"]
    GW --- D32
    D33["device-033<br/>192.0.0.35"]
    GW --- D33
    D34["device-034<br/>192.0.0.36"]
    GW --- D34
    D35["device-035<br/>192.0.0.37"]
    GW --- D35
    D36["device-036<br/>192.0.0.38"]
    GW --- D36
    D37["device-037<br/>192.0.0.39"]
    GW --- D37
    D38["device-038<br/>192.0.0.40"]
    GW --- D38
    D39["device-039<br/>192.0.0.41"]
    GW --- D39
    D40["device-040<br/>192.0.0.42"]
    GW --- D40
    D41["device-041<br/>192.0.0.43"]
    GW --- D41
    D42["device-042<br/>192.0.0.44"]
    GW --- D42
    D43["device-043<br/>192.0.0.45"]
    GW --- D43
    D44["device-044<br/>192.0.0.46"]
    GW --- D44
    D45["device-045<br/>192.0.0.47"]
    GW --- D45
    D46["device-046<br/>192.0.0.48"]
    GW --- D46
    D47["device-047<br/>192.0.0.49"]
    GW --- D47
    D48["device-048<br/>192.0.0.50"]
    GW --- D48
    D49["device-049<br/>192.0.0.51"]
    GW --- D49
    D50["device-050<br/>192.0.0.52"]
    GW --- D50
    D51["device-051<br/>192.0.0.53"]
    GW --- D51
    D52["device-052<br/>192.0.0.54"]
    GW --- D52
    D53["device-053<br/>192.0.0.55"]
    GW --- D53
    D54["device-054<br/>192.0.0.56"]
    GW --- D54
    D55["device-055<br/>192.0.0.57"]
    GW --- D55
    D56["device-056<br/>192.0.0.58"]
    GW --- D56
    D57["device-057<br/>192.0.0.59"]
    GW --- D57
    D58["device-058<br/>192.0.0.60"]
    GW --- D58
    D59["device-059<br/>192.0.0.61"]
    GW --- D59
    D60["device-060<br/>192.0.0.62"]
    GW --- D60
    D61["device-061<br/>192.0.0.63"]
    GW --- D61
    D62["device-062<br/>192.0.0.64"]
    GW --- D62
    D63["device-063<br/>192.0.0.65"]
    GW --- D63
    D64["device-064<br/>192.0.0.66"]
    GW --- D64
    D65["device-065<br/>192.0.0.67"]
    GW --- D65
    D66["device-066<br/>192.0.0.68"]
    GW --- D66
    D67["device-067<br/>192.0.0.69"]
    GW --- D67
    D68["device-068<br/>192.0.0.70"]
    GW --- D68
    D69["device-069<br/>192.0.0.71"]
    GW --- D69
    D70["device-070<br/>192.0.0.72"]
    GW --- D70
    D71["device-071<br/>192.0.0.73"]
    GW --- D71
    D72["device-072<br/>192.0.0.74"]
    GW --- D72
    D73["device-073<br/>192.0.0.75"]
    GW --- D73
    D74["device-074<br/>192.0.0.76"]
    GW --- D74
    D75["device-075<br/>192.0.0.77"]
    GW --- D75
    D76["device-076<br/>192.0.0.78"]
    GW --- D76
    D77["device-077<br/>192.0.0.79"]
    GW --- D77
    D78["device-078<br/>192.0.0.80"]
    GW --- D78
    D79["device-079<br/>192.0.0.81"]
    GW --- D79
    D80["device-080<br/>192.0.0.82"]
    GW --- D80
    D81["device-081<br/>192.0.0.83"]
    GW --- D81
    D82["device-082<br/>192.0.0.84"]
    GW --- D82
    D83["device-083<br/>192.0.0.85"]
    GW --- D83
    D84["device-084<br/>192.0.0.86"]
    GW --- D84
    D85["device-085<br/>192.0.0.87"]
    GW --- D85
    D86["device-086<br/>192.0.0.88"]
    GW --- D86
    D87["device-087<br/>192.0.0.89"]
    GW --- D87
    D88["device-088<br/>192.0.0.90"]
    GW --- D88
    D89["device-089<br/>192.0.0.91"]
    GW --- D89
    D90["device-090<br/>192.0.0.92"]
    GW --- D90
    D91["device-091<br/>192.0.0.93"]
    GW --- D91
    D92["device-092<br/>192.0.0.94"]
    GW --- D92
    D93["device-093<br/>192.0.0.95"]
    GW --- D93
    D94["device-094<br/>192.0.0.96"]
    GW --- D94
    D95["device-095<br/>192.0.0.97"]
    GW --- D95
    D96["device-096<br/>192.0.0.98"]
    GW --- D96
    D97["device-097<br/>192.0.0.99"]
    GW --- D97
    D98["device-098<br/>192.0.0.100"]
    GW --- D98
    D99["device-099<br/>192.0.0.101"]
    GW --- D99
    D100["device-100<br/>192.0.0.102"]
    GW --- D100
    D101["device-101<br/>192.0.0.103"]
    GW --- D101
    D102["device-102<br/>192.0.0.104"]
    GW --- D102
    D103["device-103<br/>192.0.0.105"]
    GW --- D103
    D104["device-104<br/>192.0.0.106"]
    GW --- D104
    D105["device-105<br/>192.0.0.107"]
    GW --- D105
    D106["device-106<br/>192.0.0.108"]
    GW --- D106
    D107["device-107<br/>192.0.0.109"]
    GW --- D107
    D108["device-108<br/>192.0.0.110"]
    GW --- D108
    D109["device-109<br/>192.0.0.111"]
    GW --- D109
    D110["device-110<br/>192.0.0.112"]
    GW --- D110
    D111["device-111<br/>192.0.0.113"]
    GW --- D111
    D112["device-112<br/>192.0.0.114"]
    GW --- D112
    D113["device-113<br/>192.0.0.115"]
    GW --- D113
    D114["device-114<br/>192.0.0.116"]
    GW --- D114
    D115["device-115<br/>192.0.0.117"]
    GW --- D115
    D116["device-116<br/>192.0.0.118"]
    GW --- D116
    D117["device-117<br/>192.0.0.119"]
    GW --- D117
    D118["device-118<br/>192.0.0.120"]
    GW --- D118
    D119["device-119<br/>192.0.0.121"]
    GW --- D119
    D120["device-120<br/>192.0.0.122"]
    GW --- D120
    D121["device-121<br/>192.0.0.123"]
    GW --- D121
    D122["device-122<br/>192.0.0.124"]
    GW --- D122
    D123["device-123<br/>192.0.0.125"]
    GW --- D123
    D124["device-124<br/>192.0.0.126"]
    GW --- D124
    D125["device-125<br/>192.0.0.127"]
    GW --- D125
    D126["device-126<br/>192.0.0.128"]
    GW --- D126
    D127["device-127<br/>192.0.0.129"]
    GW --- D127
    D128["device-128<br/>192.0.0.130"]
    GW --- D128
    D129["device-129<br/>192.0.0.131"]
    GW --- D129
    D130["device-130<br/>192.0.0.132"]
    GW --- D130
    D131["device-131<br/>192.0.0.133"]
    GW --- D131
    D132["device-132<br/>192.0.0.134"]
    GW --- D132
    D133["device-133<br/>192.0.0.135"]
    GW --- D133
    D134["device-134<br/>192.0.0.136"]
    GW --- D134
    D135["device-135<br/>192.0.0.137"]
    GW --- D135
    D136["device-136<br/>192.0.0.138"]
    GW --- D136
    D137["device-137<br/>192.0.0.139"]
    GW --- D137
    D138["device-138<br/>192.0.0.140"]
    GW --- D138
    D139["device-139<br/>192.0.0.141"]
    GW --- D139
    D140["device-140<br/>192.0.0.142"]
    GW --- D140
    D141["device-141<br/>192.0.0.143"]
    GW --- D141
    D142["device-142<br/>192.0.0.144"]
    GW --- D142
    D143["device-143<br/>192.0.0.145"]
    GW --- D143
    D144["device-144<br/>192.0.0.146"]
    GW --- D144
    D145["device-145<br/>192.0.0.147"]
    GW --- D145
    D146["device-146<br/>192.0.0.148"]
    GW --- D146
    D147["device-147<br/>192.0.0.149"]
    GW --- D147
    D148["device-148<br/>192.0.0.150"]
    GW --- D148
    D149["device-149<br/>192.0.0.151"]
    GW --- D149
    D150["device-150<br/>192.0.0.152"]
    GW --- D150
    D151["device-151<br/>192.0.0.153"]
    GW --- D151
    D152["device-152<br/>192.0.0.154"]
    GW --- D152
    D153["device-153<br/>192.0.0.155"]
    GW --- D153
    D154["device-154<br/>192.0.0.156"]
    GW --- D154
    D155["device-155<br/>192.0.0.157"]
    GW --- D155
    D156["device-156<br/>192.0.0.158"]
    GW --- D156
    D157["device-157<br/>192.0.0.159"]
    GW --- D157
    D158["device-158<br/>192.0.0.160"]
    GW --- D158
    D159["device-159<br/>192.0.0.161"]
    GW --- D159
    D160["device-160<br/>192.0.0.162"]
    GW --- D160
    D161["device-161<br/>192.0.0.163"]
    GW --- D161
    D162["device-162<br/>192.0.0.164"]
    GW --- D162
    D163["device-163<br/>192.0.0.165"]
    GW --- D163
    D164["device-164<br/>192.0.0.166"]
    GW --- D164
    D165["device-165<br/>192.0.0.167"]
    GW --- D165
    D166["device-166<br/>192.0.0.168"]
    GW --- D166
    D167["device-167<br/>192.0.0.169"]
    GW --- D167
    D168["device-168<br/>192.0.0.170"]
    GW --- D168
    D169["device-169<br/>192.0.0.171"]
    GW --- D169
    D170["device-170<br/>192.0.0.172"]
    GW --- D170
    D171["device-171<br/>192.0.0.173"]
    GW --- D171
    D172["device-172<br/>192.0.0.174"]
    GW --- D172
    D173["device-173<br/>192.0.0.175"]
    GW --- D173
    D174["device-174<br/>192.0.0.176"]
    GW --- D174
    D175["device-175<br/>192.0.0.177"]
    GW --- D175
    D176["device-176<br/>192.0.0.178"]
    GW --- D176
    D177["device-177<br/>192.0.0.179"]
    GW --- D177
    D178["device-178<br/>192.0.0.180"]
    GW --- D178
    D179["device-179<br/>192.0.0.181"]
    GW --- D179
    D180["device-180<br/>192.0.0.182"]
    GW --- D180
    D181["device-181<br/>192.0.0.183"]
    GW --- D181
    D182["device-182<br/>192.0.0.184"]
    GW --- D182
    D183["device-183<br/>192.0.0.185"]
    GW --- D183
    D184["device-184<br/>192.0.0.186"]
    GW --- D184
    D185["device-185<br/>192.0.0.187"]
    GW --- D185
    D186["device-186<br/>192.0.0.188"]
    GW --- D186
    D187["device-187<br/>192.0.0.189"]
    GW --- D187
    D188["device-188<br/>192.0.0.190"]
    GW --- D188
    D189["device-189<br/>192.0.0.191"]
    GW --- D189
    D190["device-190<br/>192.0.0.192"]
    GW --- D190
    D191["device-191<br/>192.0.0.193"]
    GW --- D191
    D192["device-192<br/>192.0.0.194"]
    GW --- D192
    D193["device-193<br/>192.0.0.195"]
    GW --- D193
    D194["device-194<br/>192.0.0.196"]
    GW --- D194
    D195["device-195<br/>192.0.0.197"]
    GW --- D195
    D196["device-196<br/>192.0.0.198"]
    GW --- D196
    D197["device-197<br/>192.0.0.199"]
    GW --- D197
    D198["device-198<br/>192.0.0.200"]
    GW --- D198
    D199["device-199<br/>192.0.0.201"]
    GW --- D199
    D200["device-200<br/>192.0.0.202"]
    GW --- D200
    classDef medium fill:#f9ab00,color:#000
    class D7 medium
```

### The verdict: is anything malicious?

We saw no sign of an attacker. One device answers without a password.

### How this could impact you

| Scenario | Risk to you |
|---|---|
| Someone opens device-007 | **Medium risk** — it has no password |

### What we recommend

Set a password on device-007.

### Details

| Name | IP | Vendor | MAC |
|---|---|---|---|
| device-001 | `192.0.0.3` | Example Vendor 1 | 02:00:00:00:00:01 |
| device-002 | `192.0.0.4` | Example Vendor 2 | 02:00:00:00:00:02 |
| device-003 | `192.0.0.5` | Example Vendor 3 | 02:00:00:00:00:03 |
| device-004 | `192.0.0.6` | Example Vendor 4 | 02:00:00:00:00:04 |
| device-005 | `192.0.0.7` | Example Vendor 5 | 02:00:00:00:00:05 |
| device-006 | `192.0.0.8` | Example Vendor 6 | 02:00:00:00:00:06 |
| device-007 | `192.0.0.9` | Example Vendor 0 | 02:00:00:00:00:07 |
| device-008 | `192.0.0.10` | Example Vendor 1 | 02:00:00:00:00:08 |
| device-009 | `192.0.0.11` | Example Vendor 2 | 02:00:00:00:00:09 |
| device-010 | `192.0.0.12` | Example Vendor 3 | 02:00:00:00:00:0a |
| device-011 | `192.0.0.13` | Example Vendor 4 | 02:00:00:00:00:0b |
| device-012 | `192.0.0.14` | Example Vendor 5 | 02:00:00:00:00:0c |
| device-013 | `192.0.0.15` | Example Vendor 6 | 02:00:00:00:00:0d |
| device-014 | `192.0.0.16` | Example Vendor 0 | 02:00:00:00:00:0e |
| device-015 | `192.0.0.17` | Example Vendor 1 | 02:00:00:00:00:0f |
| device-016 | `192.0.0.18` | Example Vendor 2 | 02:00:00:00:00:10 |
| device-017 | `192.0.0.19` | Example Vendor 3 | 02:00:00:00:00:11 |
| device-018 | `192.0.0.20` | Example Vendor 4 | 02:00:00:00:00:12 |
| device-019 | `192.0.0.21` | Example Vendor 5 | 02:00:00:00:00:13 |
| device-020 | `192.0.0.22` | Example Vendor 6 | 02:00:00:00:00:14 |
| device-021 | `192.0.0.23` | Example Vendor 0 | 02:00:00:00:00:15 |
| device-022 | `192.0.0.24` | Example Vendor 1 | 02:00:00:00:00:16 |
| device-023 | `192.0.0.25` | Example Vendor 2 | 02:00:00:00:00:17 |
| device-024 | `192.0.0.26` | Example Vendor 3 | 02:00:00:00:00:18 |
| device-025 | `192.0.0.27` | Example Vendor 4 | 02:00:00:00:00:19 |
| device-026 | `192.0.0.28` | Example Vendor 5 | 02:00:00:00:00:1a |
| device-027 | `192.0.0.29` | Example Vendor 6 | 02:00:00:00:00:1b |
| device-028 | `192.0.0.30` | Example Vendor 0 | 02:00:00:00:00:1c |
| device-029 | `192.0.0.31` | Example Vendor 1 | 02:00:00:00:00:1d |
| device-030 | `192.0.0.32` | Example Vendor 2 | 02:00:00:00:00:1e |
| device-031 | `192.0.0.33` | Example Vendor 3 | 02:00:00:00:00:1f |
| device-032 | `192.0.0.34` | Example Vendor 4 | 02:00:00:00:00:20 |
| device-033 | `192.0.0.35` | Example Vendor 5 | 02:00:00:00:00:21 |
| device-034 | `192.0.0.36` | Example Vendor 6 | 02:00:00:00:00:22 |
| device-035 | `192.0.0.37` | Example Vendor 0 | 02:00:00:00:00:23 |
| device-036 | `192.0.0.38` | Example Vendor 1 | 02:00:00:00:00:24 |
| device-037 | `192.0.0.39` | Example Vendor 2 | 02:00:00:00:00:25 |
| device-038 | `192.0.0.40` | Example Vendor 3 | 02:00:00:00:00:26 |
| device-039 | `192.0.0.41` | Example Vendor 4 | 02:00:00:00:00:27 |
| device-040 | `192.0.0.42` | Example Vendor 5 | 02:00:00:00:00:28 |
| device-041 | `192.0.0.43` | Example Vendor 6 | 02:00:00:00:00:29 |
| device-042 | `192.0.0.44` | Example Vendor 0 | 02:00:00:00:00:2a |
| device-043 | `192.0.0.45` | Example Vendor 1 | 02:00:00:00:00:2b |
| device-044 | `192.0.0.46` | Example Vendor 2 | 02:00:00:00:00:2c |
| device-045 | `192.0.0.47` | Example Vendor 3 | 02:00:00:00:00:2d |
| device-046 | `192.0.0.48` | Example Vendor 4 | 02:00:00:00:00:2e |
| device-047 | `192.0.0.49` | Example Vendor 5 | 02:00:00:00:00:2f |
| device-048 | `192.0.0.50` | Example Vendor 6 | 02:00:00:00:00:30 |
| device-049 | `192.0.0.51` | Example Vendor 0 | 02:00:00:00:00:31 |
| device-050 | `192.0.0.52` | Example Vendor 1 | 02:00:00:00:00:32 |
| device-051 | `192.0.0.53` | Example Vendor 2 | 02:00:00:00:00:33 |
| device-052 | `192.0.0.54` | Example Vendor 3 | 02:00:00:00:00:34 |
| device-053 | `192.0.0.55` | Example Vendor 4 | 02:00:00:00:00:35 |
| device-054 | `192.0.0.56` | Example Vendor 5 | 02:00:00:00:00:36 |
| device-055 | `192.0.0.57` | Example Vendor 6 | 02:00:00:00:00:37 |
| device-056 | `192.0.0.58` | Example Vendor 0 | 02:00:00:00:00:38 |
| device-057 | `192.0.0.59` | Example Vendor 1 | 02:00:00:00:00:39 |
| device-058 | `192.0.0.60` | Example Vendor 2 | 02:00:00:00:00:3a |
| device-059 | `192.0.0.61` | Example Vendor 3 | 02:00:00:00:00:3b |
| device-060 | `192.0.0.62` | Example Vendor 4 | 02:00:00:00:00:3c |
| device-061 | `192.0.0.63` | Example Vendor 5 | 02:00:00:00:00:3d |
| device-062 | `192.0.0.64` | Example Vendor 6 | 02:00:00:00:00:3e |
| device-063 | `192.0.0.65` | Example Vendor 0 | 02:00:00:00:00:3f |
| device-064 | `192.0.0.66` | Example Vendor 1 | 02:00:00:00:00:40 |
| device-065 | `192.0.0.67` | Example Vendor 2 | 02:00:00:00:00:41 |
| device-066 | `192.0.0.68` | Example Vendor 3 | 02:00:00:00:00:42 |
| device-067 | `192.0.0.69` | Example Vendor 4 | 02:00:00:00:00:43 |
| device-068 | `192.0.0.70` | Example Vendor 5 | 02:00:00:00:00:44 |
| device-069 | `192.0.0.71` | Example Vendor 6 | 02:00:00:00:00:45 |
| device-070 | `192.0.0.72` | Example Vendor 0 | 02:00:00:00:00:46 |
| device-071 | `192.0.0.73` | Example Vendor 1 | 02:00:00:00:00:47 |
| device-072 | `192.0.0.74` | Example Vendor 2 | 02:00:00:00:00:48 |
| device-073 | `192.0.0.75` | Example Vendor 3 | 02:00:00:00:00:49 |
| device-074 | `192.0.0.76` | Example Vendor 4 | 02:00:00:00:00:4a |
| device-075 | `192.0.0.77` | Example Vendor 5 | 02:00:00:00:00:4b |
| device-076 | `192.0.0.78` | Example Vendor 6 | 02:00:00:00:00:4c |
| device-077 | `192.0.0.79` | Example Vendor 0 | 02:00:00:00:00:4d |
| device-078 | `192.0.0.80` | Example Vendor 1 | 02:00:00:00:00:4e |
| device-079 | `192.0.0.81` | Example Vendor 2 | 02:00:00:00:00:4f |
| device-080 | `192.0.0.82` | Example Vendor 3 | 02:00:00:00:00:50 |
| device-081 | `192.0.0.83` | Example Vendor 4 | 02:00:00:00:00:51 |
| device-082 | `192.0.0.84` | Example Vendor 5 | 02:00:00:00:00:52 |
| device-083 | `192.0.0.85` | Example Vendor 6 | 02:00:00:00:00:53 |
| device-084 | `192.0.0.86` | Example Vendor 0 | 02:00:00:00:00:54 |
| device-085 | `192.0.0.87` | Example Vendor 1 | 02:00:00:00:00:55 |
| device-086 | `192.0.0.88` | Example Vendor 2 | 02:00:00:00:00:56 |
| device-087 | `192.0.0.89` | Example Vendor 3 | 02:00:00:00:00:57 |
| device-088 | `192.0.0.90` | Example Vendor 4 | 02:00:00:00:00:58 |
| device-089 | `192.0.0.91` | Example Vendor 5 | 02:00:00:00:00:59 |
| device-090 | `192.0.0.92` | Example Vendor 6 | 02:00:00:00:00:5a |
| device-091 | `192.0.0.93` | Example Vendor 0 | 02:00:00:00:00:5b |
| device-092 | `192.0.0.94` | Example Vendor 1 | 02:00:00:00:00:5c |
| device-093 | `192.0.0.95` | Example Vendor 2 | 02:00:00:00:00:5d |
| device-094 | `192.0.0.96` | Example Vendor 3 | 02:00:00:00:00:5e |
| device-095 | `192.0.0.97` | Example Vendor 4 | 02:00:00:00:00:5f |
| device-096 | `192.0.0.98` | Example Vendor 5 | 02:00:00:00:00:60 |
| device-097 | `192.0.0.99` | Example Vendor 6 | 02:00:00:00:00:61 |
| device-098 | `192.0.0.100` | Example Vendor 0 | 02:00:00:00:00:62 |
| device-099 | `192.0.0.101` | Example Vendor 1 | 02:00:00:00:00:63 |
| device-100 | `192.0.0.102` | Example Vendor 2 | 02:00:00:00:00:64 |
| device-101 | `192.0.0.103` | Example Vendor 3 | 02:00:00:00:00:65 |
| device-102 | `192.0.0.104` | Example Vendor 4 | 02:00:00:00:00:66 |
| device-103 | `192.0.0.105` | Example Vendor 5 | 02:00:00:00:00:67 |
| device-104 | `192.0.0.106` | Example Vendor 6 | 02:00:00:00:00:68 |
| device-105 | `192.0.0.107` | Example Vendor 0 | 02:00:00:00:00:69 |
| device-106 | `192.0.0.108` | Example Vendor 1 | 02:00:00:00:00:6a |
| device-107 | `192.0.0.109` | Example Vendor 2 | 02:00:00:00:00:6b |
| device-108 | `192.0.0.110` | Example Vendor 3 | 02:00:00:00:00:6c |
| device-109 | `192.0.0.111` | Example Vendor 4 | 02:00:00:00:00:6d |
| device-110 | `192.0.0.112` | Example Vendor 5 | 02:00:00:00:00:6e |
| device-111 | `192.0.0.113` | Example Vendor 6 | 02:00:00:00:00:6f |
| device-112 | `192.0.0.114` | Example Vendor 0 | 02:00:00:00:00:70 |
| device-113 | `192.0.0.115` | Example Vendor 1 | 02:00:00:00:00:71 |
| device-114 | `192.0.0.116` | Example Vendor 2 | 02:00:00:00:00:72 |
| device-115 | `192.0.0.117` | Example Vendor 3 | 02:00:00:00:00:73 |
| device-116 | `192.0.0.118` | Example Vendor 4 | 02:00:00:00:00:74 |
| device-117 | `192.0.0.119` | Example Vendor 5 | 02:00:00:00:00:75 |
| device-118 | `192.0.0.120` | Example Vendor 6 | 02:00:00:00:00:76 |
| device-119 | `192.0.0.121` | Example Vendor 0 | 02:00:00:00:00:77 |
| device-120 | `192.0.0.122` | Example Vendor 1 | 02:00:00:00:00:78 |
| device-121 | `192.0.0.123` | Example Vendor 2 | 02:00:00:00:00:79 |
| device-122 | `192.0.0.124` | Example Vendor 3 | 02:00:00:00:00:7a |
| device-123 | `192.0.0.125` | Example Vendor 4 | 02:00:00:00:00:7b |
| device-124 | `192.0.0.126` | Example Vendor 5 | 02:00:00:00:00:7c |
| device-125 | `192.0.0.127` | Example Vendor 6 | 02:00:00:00:00:7d |
| device-126 | `192.0.0.128` | Example Vendor 0 | 02:00:00:00:00:7e |
| device-127 | `192.0.0.129` | Example Vendor 1 | 02:00:00:00:00:7f |
| device-128 | `192.0.0.130` | Example Vendor 2 | 02:00:00:00:00:80 |
| device-129 | `192.0.0.131` | Example Vendor 3 | 02:00:00:00:00:81 |
| device-130 | `192.0.0.132` | Example Vendor 4 | 02:00:00:00:00:82 |
| device-131 | `192.0.0.133` | Example Vendor 5 | 02:00:00:00:00:83 |
| device-132 | `192.0.0.134` | Example Vendor 6 | 02:00:00:00:00:84 |
| device-133 | `192.0.0.135` | Example Vendor 0 | 02:00:00:00:00:85 |
| device-134 | `192.0.0.136` | Example Vendor 1 | 02:00:00:00:00:86 |
| device-135 | `192.0.0.137` | Example Vendor 2 | 02:00:00:00:00:87 |
| device-136 | `192.0.0.138` | Example Vendor 3 | 02:00:00:00:00:88 |
| device-137 | `192.0.0.139` | Example Vendor 4 | 02:00:00:00:00:89 |
| device-138 | `192.0.0.140` | Example Vendor 5 | 02:00:00:00:00:8a |
| device-139 | `192.0.0.141` | Example Vendor 6 | 02:00:00:00:00:8b |
| device-140 | `192.0.0.142` | Example Vendor 0 | 02:00:00:00:00:8c |
| device-141 | `192.0.0.143` | Example Vendor 1 | 02:00:00:00:00:8d |
| device-142 | `192.0.0.144` | Example Vendor 2 | 02:00:00:00:00:8e |
| device-143 | `192.0.0.145` | Example Vendor 3 | 02:00:00:00:00:8f |
| device-144 | `192.0.0.146` | Example Vendor 4 | 02:00:00:00:00:90 |
| device-145 | `192.0.0.147` | Example Vendor 5 | 02:00:00:00:00:91 |
| device-146 | `192.0.0.148` | Example Vendor 6 | 02:00:00:00:00:92 |
| device-147 | `192.0.0.149` | Example Vendor 0 | 02:00:00:00:00:93 |
| device-148 | `192.0.0.150` | Example Vendor 1 | 02:00:00:00:00:94 |
| device-149 | `192.0.0.151` | Example Vendor 2 | 02:00:00:00:00:95 |
| device-150 | `192.0.0.152` | Example Vendor 3 | 02:00:00:00:00:96 |
| device-151 | `192.0.0.153` | Example Vendor 4 | 02:00:00:00:00:97 |
| device-152 | `192.0.0.154` | Example Vendor 5 | 02:00:00:00:00:98 |
| device-153 | `192.0.0.155` | Example Vendor 6 | 02:00:00:00:00:99 |
| device-154 | `192.0.0.156` | Example Vendor 0 | 02:00:00:00:00:9a |
| device-155 | `192.0.0.157` | Example Vendor 1 | 02:00:00:00:00:9b |
| device-156 | `192.0.0.158` | Example Vendor 2 | 02:00:00:00:00:9c |
| device-157 | `192.0.0.159` | Example Vendor 3 | 02:00:00:00:00:9d |
| device-158 | `192.0.0.160` | Example Vendor 4 | 02:00:00:00:00:9e |
| device-159 | `192.0.0.161` | Example Vendor 5 | 02:00:00:00:00:9f |
| device-160 | `192.0.0.162` | Example Vendor 6 | 02:00:00:00:00:a0 |
| device-161 | `192.0.0.163` | Example Vendor 0 | 02:00:00:00:00:a1 |
| device-162 | `192.0.0.164` | Example Vendor 1 | 02:00:00:00:00:a2 |
| device-163 | `192.0.0.165` | Example Vendor 2 | 02:00:00:00:00:a3 |
| device-164 | `192.0.0.166` | Example Vendor 3 | 02:00:00:00:00:a4 |
| device-165 | `192.0.0.167` | Example Vendor 4 | 02:00:00:00:00:a5 |
| device-166 | `192.0.0.168` | Example Vendor 5 | 02:00:00:00:00:a6 |
| device-167 | `192.0.0.169` | Example Vendor 6 | 02:00:00:00:00:a7 |
| device-168 | `192.0.0.170` | Example Vendor 0 | 02:00:00:00:00:a8 |
| device-169 | `192.0.0.171` | Example Vendor 1 | 02:00:00:00:00:a9 |
| device-170 | `192.0.0.172` | Example Vendor 2 | 02:00:00:00:00:aa |
| device-171 | `192.0.0.173` | Example Vendor 3 | 02:00:00:00:00:ab |
| device-172 | `192.0.0.174` | Example Vendor 4 | 02:00:00:00:00:ac |
| device-173 | `192.0.0.175` | Example Vendor 5 | 02:00:00:00:00:ad |
| device-174 | `192.0.0.176` | Example Vendor 6 | 02:00:00:00:00:ae |
| device-175 | `192.0.0.177` | Example Vendor 0 | 02:00:00:00:00:af |
| device-176 | `192.0.0.178` | Example Vendor 1 | 02:00:00:00:00:b0 |
| device-177 | `192.0.0.179` | Example Vendor 2 | 02:00:00:00:00:b1 |
| device-178 | `192.0.0.180` | Example Vendor 3 | 02:00:00:00:00:b2 |
| device-179 | `192.0.0.181` | Example Vendor 4 | 02:00:00:00:00:b3 |
| device-180 | `192.0.0.182` | Example Vendor 5 | 02:00:00:00:00:b4 |
| device-181 | `192.0.0.183` | Example Vendor 6 | 02:00:00:00:00:b5 |
| device-182 | `192.0.0.184` | Example Vendor 0 | 02:00:00:00:00:b6 |
| device-183 | `192.0.0.185` | Example Vendor 1 | 02:00:00:00:00:b7 |
| device-184 | `192.0.0.186` | Example Vendor 2 | 02:00:00:00:00:b8 |
| device-185 | `192.0.0.187` | Example Vendor 3 | 02:00:00:00:00:b9 |
| device-186 | `192.0.0.188` | Example Vendor 4 | 02:00:00:00:00:ba |
| device-187 | `192.0.0.189` | Example Vendor 5 | 02:00:00:00:00:bb |
| device-188 | `192.0.0.190` | Example Vendor 6 | 02:00:00:00:00:bc |
| device-189 | `192.0.0.191` | Example Vendor 0 | 02:00:00:00:00:bd |
| device-190 | `192.0.0.192` | Example Vendor 1 | 02:00:00:00:00:be |
| device-191 | `192.0.0.193` | Example Vendor 2 | 02:00:00:00:00:bf |
| device-192 | `192.0.0.194` | Example Vendor 3 | 02:00:00:00:00:c0 |
| device-193 | `192.0.0.195` | Example Vendor 4 | 02:00:00:00:00:c1 |
| device-194 | `192.0.0.196` | Example Vendor 5 | 02:00:00:00:00:c2 |
| device-195 | `192.0.0.197` | Example Vendor 6 | 02:00:00:00:00:c3 |
| device-196 | `192.0.0.198` | Example Vendor 0 | 02:00:00:00:00:c4 |
| device-197 | `192.0.0.199` | Example Vendor 1 | 02:00:00:00:00:c5 |
| device-198 | `192.0.0.200` | Example Vendor 2 | 02:00:00:00:00:c6 |
| device-199 | `192.0.0.201` | Example Vendor 3 | 02:00:00:00:00:c7 |
| device-200 | `192.0.0.202` | Example Vendor 4 | 02:00:00:00:00:c8 |
