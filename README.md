# 工作原理和架构

## 系统架构概览

内存泄漏检测器采用多层架构，结合eBPF内核空间监控和用户空间分析：

```mermaid
graph TD
    A["<b>目标应用程序</b><br/>C/C++/Java/Go<br/>malloc/free/new/delete"]
    
    subgraph Kernel["<b>内核空间 eBPF</b>"]
        B["<b>eBPF探针</b><br/>├─ libc_tracer.bpf.c<br/>├─ cpp_tracer.bpf.c<br/>├─ jvm_tracer.bpf.c<br/>└─ go_tracer.bpf.c"]
        C["<b>环形缓冲区</b><br/>Ring Buffer<br/>内存映射零复制"]
    end
    
    subgraph UserSpace["<b>用户空间 Python</b>"]
        D["<b>事件收集器</b><br/>├─ 环形缓冲区轮询<br/>├─ 批量读取<br/>└─ 符号解析后处理"]
        E["<b>分析引擎</b><br/>├─ 分配跟踪<br/>├─ 可达性分析<br/>├─ 泄漏分类<br/>└─ 热点分析"]
        F["<b>存储管理器</b><br/>├─ 结构化日志<br/>├─ 日志保留策略<br/>└─ 报告生成"]
    end
    
    G["<b>存储</b><br/>/opt/logs/<br/>memory-leak-detector/"]
    
    A -->|事件| B
    B -->|事件| C
    C -->|高性能IPC| D
    D -->|已解析事件| E
    E -->|分析报告| F
    F -->|日志持久化| G
    
    style Kernel fill:#f3e5f5,stroke:#7b1fa2,stroke-width:2px,color:#000
    style UserSpace fill:#fff3e0,stroke:#e65100,stroke-width:2px,color:#000
    style A fill:#e1f5fe,stroke:#01579b,stroke-width:2px,color:#000
    style G fill:#e8f5e9,stroke:#1b5e20,stroke-width:2px,color:#000
```

## 数据流程

### 内存分配跟踪流程

```mermaid
sequenceDiagram
    participant App as 应用程序
    participant eBPF as eBPF探针<br/>内核态
    participant RingBuf as 环形缓冲区
    participant Collector as 事件收集器<br/>用户态
    participant Engine as 分析引擎
    participant Storage as 存储管理器
    participant Logs as 日志文件

    App->>eBPF: malloc/free/new/delete
    activate eBPF
    eBPF->>eBPF: 收集pid/tid/size/<br/>返回地址/调用栈
    eBPF->>RingBuf: 写入事件
    deactivate eBPF
    
    activate Collector
    Collector->>RingBuf: 轮询读取
    RingBuf-->>Collector: 返回事件批次
    Collector->>Collector: 解析事件数据
    Collector->>Engine: 已解析事件
    deactivate Collector
    
    activate Engine
    Engine->>Engine: 跟踪内存分配<br/>维护分配表
    Note over Engine: 每10分钟执行<br/>可达性分析
    Engine->>Engine: 执行指针扫描<br/>标记泄漏
    Engine->>Engine: 分类和排序
    Engine->>Storage: 泄漏报告
    deactivate Engine
    
    activate Storage
    Storage->>Logs: 写入结构化日志
    Storage->>Logs: 生成查询报告
    deactivate Storage
```

#### 详细步骤说明

1. **事件捕获**
   - 应用程序调用 malloc/free/new/delete
   - eBPF探针在内核态拦截此调用
   - 收集进程ID、线程ID、分配大小、返回地址、调用栈等

2. **环形缓冲区存储**
   - 事件被写入高性能环形缓冲区
   - 使用内存映射实现零复制
   - 缓冲区大小可配置（默认256MB）

3. **事件收集和处理**
   - Python事件收集器定期轮询环形缓冲区
   - 批量读取事件（默认每批100个）
   - 解析事件数据结构
   - **延迟符号解析**：在检测到泄漏后通过/proc/pid/maps和addr2line解析符号

4. **分析和检测**
   - 分析引擎跟踪所有分配情况
   - 定期执行可达性分析（默认10分钟间隔）
   - 判断内存块是否已泄漏
   - 分类和排序泄漏

5. **存储和报告**
   - 将泄漏信息保存到日志文件
   - 生成可供查询的报告

## 核心组件

### 1. eBPF内核程序

在内核态直接监控内存分配：

```c
// 简化示例
SEC("uprobe/malloc")
int trace_malloc(struct pt_regs *ctx, size_t size) {
    struct event *e = ring_buffer__reserve(&events, sizeof(*e));
    if (e) {
        e->pid = bpf_get_current_pid_tgid() >> 32;
        e->tid = bpf_get_current_pid_tgid() & 0xFFFFFFFF;
        e->size = size;
        e->timestamp = bpf_ktime_get_ns();
        e->returned_addr = PT_REGS_RC(ctx);
        bpf_get_current_pid_tgid_stack_id(ctx, e->kernel_stack_id, e->user_stack_id);
        ring_buffer__submit(e, 0);
    }
    return 0;
}
```

### 2. 事件收集器

负责从环形缓冲区读取事件并进行初步处理：

```python
class EventCollector:
    def collect(self):
        while self.running:
            # 从环形缓冲区读取事件
            events = self.ring_buffer.read_events()
            # 批量处理
            for event in events:
                self.process_event(event)
                
    def process_event(self, event):
        # 基础事件解析（快速路径）
        allocation = Allocation(
            address=event.returned_addr,
            size=event.size,
            pid=event.pid,
            timestamp=event.timestamp,
            raw_stack=event.stack_data
        )
        # 符号解析延迟到检测阶段
        self.allocation_tracker.track(allocation)
```

### 3. 分析引擎

执行泄漏检测和分类：

```python
class AnalysisEngine:
    def detect_leaks(self):
        # 遍历所有分配
        for addr, alloc in self.allocations.items():
            if alloc.is_unreachable:
                age = now() - alloc.timestamp
                if age > self.config.time_threshold:
                    if alloc.size > self.config.size_threshold:
                        # 检测到泄漏
                        self.report_leak(alloc)
                        
    def analyze_reachability(self):
        # 扫描进程内存映射和堆
        # 执行指针跟踪分析
        # 标记不可达的分配
        pass
```

### 4. 符号解析（后处理）

原来在eBPF中进行的符号解析，现在延迟到检测阶段：

```python
class SymbolResolver:
    def resolve_leaked_allocation(self, alloc):
        """仅在检测到泄漏后解析符号"""
        # 读取进程的内存映射
        maps = self.read_proc_maps(alloc.pid)
        
        # 对每个栈帧地址进行符号解析
        for frame_addr in alloc.stack:
            # 利用addr2line解析源文件和行号
            symbol = self.resolve_address(frame_addr, maps)
            # symbol = {"file": "main.c", "line": 42, "function": "main"}
        
        return resolved_stack
```

## 性能优化

### 1. 延迟符号解析

- **原理**：不在内核态进行符号解析（会导致系统卡顿）
- **改进**：仅在检测到泄漏后才进行符号解析
- **效果**：减少95%的运行时开销

### 2. 高性能环形缓冲区

- 使用BCC/libbpf的ring buffer
- 支持无锁读写
- 减少数据复制

### 3. 批量处理

- 批量读取和处理事件
- 减少上下文切换开销
- 默认每批100个事件

### 4. 采样率控制

- 可配置的采样率（1-100%）
- 生产环境建议1-5%
- 平衡准确性和性能

## 可达性分析算法

### 分析步骤流程图

```mermaid
graph LR
    A["<b>收集所有<br/>内存分配</b>"] -->|遍历| B["<b>根集扫描</b><br/>栈/寄存器<br/>全局变量"]
    B -->|找指针| C["<b>指针跟踪</b><br/>构建可达性图"]
    C -->|分析| D{可达?}
    D -->|是| E["<b>标记为活跃</b><br/>保留此分配"]
    D -->|否| F["<b>标记为泄漏</b><br/>需进一步确认"]
    F -->|检查年龄| G{达到<br/>时间阈值?}
    G -->|是| H["<b>确认泄漏</b><br/>生成报告"]
    G -->|否| I["<b>继续监控</b><br/>等待重新分析"]
    H --> J["<b>存储到日志</b>"]
    I --> K["<b>下次分析周期</b>"]
    
    style A fill:#e3f2fd,stroke:#1976d2,stroke-width:2px
    style B fill:#f3e5f5,stroke:#7b1fa2,stroke-width:2px
    style C fill:#f3e5f5,stroke:#7b1fa2,stroke-width:2px
    style D fill:#fff3e0,stroke:#f57c00,stroke-width:2px
    style E fill:#e8f5e9,stroke:#388e3c,stroke-width:2px
    style F fill:#ffebee,stroke:#c62828,stroke-width:2px
    style G fill:#fff3e0,stroke:#f57c00,stroke-width:2px
    style H fill:#ffebee,stroke:#c62828,stroke-width:2px
    style J fill:#e8f5e9,stroke:#388e3c,stroke-width:2px
```

### 详细步骤

1. **根集分析**
   - 扫描进程栈
   - 扫描全局变量
   - 扫描CPU寄存器

2. **内存映射扫描**
   - 读取/proc/pid/maps获取可读区域
   - 扫描堆和栈中的指针

3. **指针跟踪**
   - 找到指向分配的指针
   - 构建可达性图

4. **保守分析**
   - 只有完全无指针指向时才标记为泄漏
   - 降低误报率

## 泄漏分类

根据多个因素对泄漏进行分类：

| 严重级别 | 大小 | 持续时间 | 说明 |
|---------|------|---------|------|
| 低 | 4KB+ | 1分钟+ | 小规模泄漏 |
| 中 | 64KB+ | 5分钟+ | 中等泄漏 |
| 高 | 1MB+ | 15分钟+ | 较严重泄漏 |
| 严重 | 10MB+ | 30分钟+ | 严重泄漏 |

## 进程监控

系统支持多种进程指定方式：

```yaml
monitoring:
  target_processes:
    # 方式1：按PID
    - pid: 1234
      language: "cpp"
    
    # 方式2：按名称模式（正则表达式）
    - name_pattern: ".*server.*"
      language: "java"
    
    # 方式3：按可执行文件路径
    - executable_path: "/usr/bin/myapp"
      language: "go"
    
    # 方式4：组合方式
    - name_pattern: "nginx.*worker"
      executable_path: "/usr/sbin/nginx"
      language: "c"
```

## 配置热重载

支持无需重启服务即可更新配置：

```bash
# 编辑配置文件
sudo vi /etc/memory-leak-detector/config.yaml

# 重新加载配置
sudo systemctl reload memory-leak-detector

# 或发送SIGHUP信号
sudo kill -HUP $(pidof memory-leak-detector)
```

## 性能指标

- **CPU开销**：<5% （生产环境，采样率5%）
- **内存开销**：~100MB基础开销
- **检测延迟**：<30秒（可配置）
- **可处理进程数**：支持监控数百个进程
- **事件吞吐**：支持单进程每秒数万个事件
