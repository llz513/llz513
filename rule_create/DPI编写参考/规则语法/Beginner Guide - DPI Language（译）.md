# Beginner Guide \- DPI Language（译）

# 基础概念

## 漏洞（Vulnerability）

软件系统或组件对未经授权的访问、更改或信息披露开放的程度，并且容易受到系统服务的干扰或中断。

## 漏洞利用（Exploit）

能够利用漏洞的软件程序。可以编写漏洞利用来获得未经授权的访问、更改或破坏信息、披露信息或中断系统服务

## 网络连接（Connections）

连接是TCP/IP流或UDP/ICMP数据流。一个连接有许多关联的连接类型（ctype）。过滤器/DPI规则是与特定连接类型关联的规则组。规则是在发生某些条件时应执行的指令。

## 漏洞（DPI）规则

可以编写过滤器来检测通用攻击。例如，特定服务中可能存在漏洞，无法正确检查参数大小，从而允许缓冲区溢出。即使不存在已知的漏洞利用（exp），但应用程序可以监控传递给该服务的参数大小，如果参数大小足以利用漏洞，则阻止或警报。

## 基于漏洞利用 （DPI） 的规则

漏洞利用程序发布后，它通常会有一组更具体的条件可以监控 \- 可能是特定的字节序列、字符串、填充或特定的参数大小。如果满足这些特定条件，则可以针对该命名漏洞发出警报。

## 误报（False Positives）

当 IDS 算法检测到某种活动并且该活动不是恶意或可疑的时，这种检测称为误报。重要的是要认识到，从 IDS 的角度来看，它并没有做任何错误的事情。它的算法没有犯错;算法并不完美。

## 漏报（False Negatives）

漏报指IDS受到有效的攻击，但未被检测到。误判的原因可能有很多。一个示例假设可能是我们可能只是在URL中寻找对UNIX“/etc/passwd”文件的引用。如果IDS只是在任何Web URL中查找“/etc/passwd”的出现，则会对提供“/etc/opt/…/passwd”的人给出误判。

# 签名（规则）创建步骤

此签名创建文档可能附加了许多漏洞，因为无法考虑过程中的每一步。但是，它可能有助于初学入门。

## Step 1

选择/识别需要为其创建签名的漏洞。此时应该对漏洞进行严重性分类（应明确说明漏洞签名的输入标准。应优先考虑中等或高严重性级别的漏洞）。

## Step 2

根据需要获取尽可能多的信息。

## Step 3

现在您应该能够回答了。我们是否可以访问易受攻击的应用程序？如果是，那么是否可以获取副本（可能是商业应用程序的试用副本）然后安装它。

## Step 4

现在我们是否可以访问POC/漏洞利用/工具，如果是，则尝试利用该应用程序？

## Step 5

如果我们既没有易受攻击的应用程序，也没有漏洞利用/POC，则再次进行第1步。

## Step 6

在我们的IDS中运行漏洞利用，看看它是否在任何其他签名下被检测到。

## Step 7

在执行第6步时捕获数据包。例如：Wireshark可用于捕获。

## Step 8

现在研究数据包捕获以及漏洞信息。尝试通过在恶意数据包中找到正常数据包中不存在的独特内容来创建签名。

## Step 9

需要注意的事项：会话方向、TCP标志、数据包方向、独特模式、深度/偏移量、协议、事务ID、有效负载长度。

基本上，可以帮助唯一识别该数据包的东西。

## Step 10

决定签名的类别并填写其他签名选项。

## Step 11

确保签名具有可接受的误报和误报水平（检查的方法之一可能是通过我们的pcaps数据库运行）

## Step 12

创建签名后；对我们的IDS进行自定义更新，然后在其中运行漏洞利用，看看签名是否被触发。

# DPI 规则语法

趋势科技服务器深度安全防护系统提供基于 XML 的语言，用于检查数据包内容并决定是记录事件还是重置连接。

## DPI 规则的注意事项

DPI 规则对网络数据进行作，因为数据包在传送到应用程序之前（对于传入数据包）或在网络上传输之前（对于传出数据包）在内核中进行处理。因此，规则的效率非常重要，而 DPI 规则仅限于简单的指令操作。

以下是检测模式（Pattern）触发的简单规则示例：

```XML
<rule pat="hello"> 
    log "hello found" 
</rule>
```

此模式规则由数据包中存在字符串 hello 触发。触发规则时，将执行作代码块以将事件记录到安全管理器。字符串 “hello found” 在安全管理器中的事件中作为注释提供

请注意，默认情况下，模式规则不区分大小写，即，此规则将在字符串 “hello”、“HELLO”、“hElLo” 的任何变体上触发。

请注意，DPI 引擎不会直接对原始数据包数据应用模式规则。恶意负载可以分成多个段或数据包片段，不按顺序传输或以单字节段传输。DPI 引擎通过在模式规则分析之前分析数据流来防止此类可能的攻击。

## 特殊符号转义

某些字符在 XML 中具有特殊含义，如果要在模式或注释字符串中使用，则必须用 XML 实体引用表示这些字符。对于以下字符，这是必需的

|\<|\&lt;|
|---|---|
|\>|\&gt;|
|\&|\&amp;|
|"|\&quot;|
|'|\&apos;|

例如，要匹配字符串 one\&“2”，请使用

```XML
<rule pat="one&amp;&quot;2&quot;"> log "onetwo" </rule>
```

有时，使用十六进制编码模式可能更方便有关模式的更多信息\.

如果这些字符使用不当，则在分配这些字符时将导致客户端更新时报系统错误。

## 应用程序类型和规则说明

默认情况下，规则作为在正向连接方向上找到的模式触发。方向的含义取决于规则的部署位置。

1. 在 Web 服务器上，到达端口 80 的传入 http （`incoming`）请求将被视为正向（`Forward`），而来自 Web 服务器的传出 http （`outgoing`）响应将被视为反向（`Backward`）



2. 在 Web 客户端上，发往端口 80 的传出 http （`outgoing`）请求将被视为正向，而传入的回复将被视为反向（`incoming`）。

DPI 规则可以包含多个模式规则，这些规则在向前或向后查找字符串。

```bash
<fwd pat="hello">log "hello found"</fwd>   //正向
<bwd pat="goodbye"> log "goodbye"</bwd>     //反向
```

## 使用State优化规则

在上面的示例中，无论是否看到 “hello”，都会触发 “goodbye” 事件。我们可以修改此规则，以便仅在已经看到 “hello” 时，“goodbye” 才有意义。

```xml
<fwd pat="hello"> stateset 1 </fwd> 
<!-- this rule resets the connection when goodbye is seen after hello --> 
<bwd pat="goodbye" state="1"> log "goodbye" stateset 0 </bwd>
```

这些规则说明了如何使用 “stateset”作指令和 “state” 规则约束属性来实现一个简单的状态机，该状态机会持续识别同一连接上反向出现的 “hello” 后跟 “goodbye”

可以一起定义任意数量的模式规则，以这种方式跟踪状态。

## 注释

随着规则开始变得复杂，添加注释会很有帮助，如上例规则所示。注释还可用于在测试时暂时屏蔽某些部分。标准 XML 注释与表单 \<\!\-\- \.\.\. \-\-\> 一起使用。

# 更多规则动作

## 重置连接（drop）

要重置连接，请使用 drop 指令

```XML
<rule pat="bad"> drop "bad found"</rule>
```

当使用 “drop” 指令重置连接时，即使在同一个数据包中，也不会对该连接或任何其他内容执行进一步的规则（当然，连接会重置到两个端点，并且不允许进一步的数据包）

## 检测和阻止模式

可以将 DPI 规则置于检测模式。在这种情况下，将记录此类 DPI 规则执行的 drop 指令，但不会导致连接重置。由于连接未重置，因此仍将执行其他规则，因为可能还有其他 DPI 规则在阻止模式下运行

此外，DPI 引擎也可以置于“检测模式”。在此模式下，连接不会重置，但会停止对进一步规则的处理。

# 更多规则属性

除非满足前提条件，否则可以使用多个约束属性来限制规则触发：

## 状态机 state

`state `属性指定仅当上一个匹配动作已将当前状态设置为指定值时，才执行相关的规则匹配动作。该值可以在 0\-255 范围内。如果未指定 `state `属性，则无论当前状态如何，都会触发该规则动作的执行。

## 大小写区分 Case

case 属性可用于要求完全匹配大小写：

```XML
<fwd pat="hello" case="1"> ... </fwd>
```

case属性的值“1”指定ASCII字母字符的不区分大小写的匹配。

值“0”表示不区分大小写，这是默认值。

大小写精确匹配比不区分大小写的匹配稍慢，并且仅限于长度为32字节或更短的字符串模式。

感觉值1有些怪异，但原文就是这样的。。。

A value of "1" for the case attribute specififies case insensitive matching for the ASCII alphabetic characters\.

A value of "0" means case insensitive which is the default\. 

## 距离约束 dist

`dist`属性可用于要求两个pat出现在彼此的指定范围内。

```bash
<fwd pat="hello"> ... </fwd> 
<fwd pat="goodbye" dist="10,20"> log "goodbye" </fwd> 
<fwd pat="salut" distmax="10"> log "salut" </fwd> 
<fwd pat="ciao" distmin="10"> log "ciao" </fwd>
```

该属性的第一种形式指定将检测到 “goodbye”，但前提是它与另一个模式的出现相距 10 到 20 字节。

第二种形式 distmax 仅指定距离的上限，而不指定下限。

最后一种形式没有指定上限，只指定了下限。

请注意，距离约束仅适用于同个连接方向上的pat，不能在正向pat和反向pat之间使用距离约束。

## 计数器 counters

有时在一定距离内没有pat的情况下触发规则是有用的，因为限制标头字段最大大小的示例。一个pat规则可用于启动计数器，如果需要，另一个规则可以清除计数器。计数器可用于触发没有特定pat的规则

```xml
<fwd pat="HELLO">
 <!-- start a counter that if not cleared causes the next rule to be executed in 1024 bytes --> 
startcount 1024 
</fwd>
<!-- reset if the line is longer than 1024 bytes --> 
<counter> stateset 0 </counter> 
<!-- clear the counter when newline is found --> 
<fwd pat="\n"> clrcount </fwd>
```

在同一组规则中，一次只能有一个计数器处于活动状态。如果另一个计数器在待处理时启动，则会自动清除待处理计数器。请注意，如果规则启动计数器，则必须后跟 \<counter\> \.\.\.\</counter\>。这是由规则编译器强制执行的

# Patterns更多信息

模式仅限于固定长度的字符串。这些可能包括通配符，如下所示：

|\\a \(\\A\)|字母 a\-z A\-Z \(非字母\)|
|---|---|
|\\w \(\\W\)|字母数字 a\-zA\-Z0\-9 \(非字母数字\) |
|\\d \(\\D\) |数字 0\-9 \(非数字\)|
|\\s \(\\S\)|空白符\(非空白符\) \[换行,tab,回车,空格\] |
|\\p \(\\P\)|标点字符（非标点字符）Punctuation character, printable ascii other than above|
|\\c \(\\C\)|不可见ascii字符，小于32或大于等于127，不包括空格（可见ascii字符）|
|\\\. |任意字符|

在上表中，大写通配符表示小写通配符的相反内容。例如，a 表示所有字母字符，A 表示倒数或每个非字母字符

必须按如下方式引用或转义特殊保留字符或二进制字符

|\\x|16进制，如\\xDD|
|---|---|
|\\\\|'\\'  反斜杠转义|
|\\\||'\|'  管道符号转义|
|\|xx xx xx\.\.\.\||16进制序列，如\|0d 0a 0d 0a\||

注意：

1. pat不能仅由通配符组成

2. 默认情况下，16进制序列仍然不区分大小写

3. 不允许使用正则表达式样式的可变长度序列（如 \+，\*）

例如：

```XML
<rule pat="|90 E8 C0 FF FF FF|/bin/sh" case="1"> drop "IMAP overflow" </rule> 
<rule pat="port\s\d\d"> ...</rule>
```

# 高级规则动作

当模式规则触发且满足约束时，将执行该规则的作。到目前为止，我们已经看到了简单的 `log`、`drop` 和 `stateset`等动作。Actions 可用于定义比distance、case 更复杂的约束条件。

Actions 主要定义为一系列低等级（更底层）指令。这些指令可以访问一组虚拟寄存器，并且可以执行简单的算术和比较运算。Actions 也可以具有条件 if\-then\-else 块。每条指令都有以下格式之一：

```XML
instruction  STRING  
instruction  REG  OPAND
```

例如：

```xml
<fwd pat="login"> 
    add r5 0x100 <!-- add 100 hex (256) to r5 --> 
</fwd> 
<fwd pat="two"> 
    add r4 256 <!-- add 256 decimal to r4 --> 
    load r6 r4 <!-- assign r4 to r6 --> 
    <if>eq r4 r5<then/> 
        log "ok" 
    </if>
</fwd>
```

## 寄存器说明

定义了以下虚拟寄存器 r0\-r7 和 c0\-c7 以用于指令操作。

|Register \#|Filter Register \(r0\-r7\)|Connection Register \(c0\-c7\)|
|---|---|---|
|0|State|Connection State|
|1|Cursor|UTC time/seconds|
|2|Reserved|Pkt count|
|3|Reserved|Reserved|
|4\-7|User defined|User defined|

寄存器属性说明：

1. 状态寄存器\(c0\)是引用state属性所使用的状态的另一种方式。

2. 数据包计数寄存器\(c2\)跟踪每个寄存器中处理的数据包数量连接方向。

3. c1寄存器跟踪当前时间（自1970年以来以秒为单位）。

这些寄存器可用于表达基于时间或数据包的约束。

注意：

1. 寄存器 C0\-C3 和 R0\-R3 具有预定义的含义

2. 寄存器 R4\-R7、C4\-C7 可自定义应用

3. 连接寄存器 C0\-C7 在同一连接上的所有规则之间共享（每个连接都有自己的 SET）

4. 寄存器 r0\-r7 是 DPI Rul 中每组规则的私有寄存器

5. 所有寄存器都可以包含 32 位值

r1寄存器是Cursor？那么我们可以通过寄存器r1移动当前匹配起始点？

存疑，需测试。

## 寄存器访问

值可以放入寄存器中，并使用 `load `指令在寄存器之间移动：

```xml
<rule pat="test"> 
    load r4 100 <!-- load value 100 decimal into r4 --> 
    load r5 r4 <!-- copy contents of register r4 into r5 --> 
</rule>
```

由于 r0 是状态寄存器，因此 `stateset `指令实际上只是 `load `指令的简写（封装）;以下是等效的：

```xml
<rule pat="test"> 
    load r0 1 
    stateset 1 <!-- same as above --> 
</rule>
```

## 寄存器比较

可以使用 `if`语块和比较指令去比对寄存器。例如，当模式 “login” 出现 3 次以上时，以下规则将重置连接：

```XML
<rule pat="login"> 
    add r4 1 
    <if>gt r4 3<then/> 
        drop "repeated3" 
    </if> 
</rule>
```



### If 语句

`if` 语句具有通用格式：

```xml
<if> (condition) <then/> 
    <!-- if blocks can be nested --> 
    <if> (condition) <then/> 
        (statements) 
    </if> 
<elseif/> (else condition) <then/> 
    (elseif statements) 
<else/> 
    (else statements) 
</if>
```

### Break 语句

`break` 指令停止处理该作的进一步指令。这有时有助于简化嵌套的 if 块

```XML
<if>lt r4 0<then/> 
    break 
</if> 
<if>gt r4 10<then/> 
    drop "range" 
</if>
```

以下指令可用于比较寄存器：

### Equality（等于）

|指令|含义（为真）|
|---|---|
|eq|REG == OPERAND|
|\!eq|REG \!= OPERAND|

### 有符号数比较

以下说明将 寄存器（register） 和 操作数（operand） 视为有符号 32 位数进行比较：

|指令|含义（为真）|
|---|---|
|gt|True if REG \> OPERAND|
|\!gt|True if REG \<= OPERAND|
|lt|True if REG \< OPERAND|
|\!lt|True if REG \>= OPERAND|

### 无符号数比较

以下说明将寄存器和作数视为无符号 32 位数。

|指令|含义（为真）|
|---|---|
|ugt|Unsigned: REG \> OPERAND|
|\!ugt|Unsigned: REG \<= OPERAND|
|ult|Unsigned: REG \< OPERAND|
|\!ult|Unsigned: REG \>= OPERAND|

### 模运算比较（Modulo32）

以下指令将寄存器和操作数视为modulo32数。像TCP这样的协议使用跨越32位边界的序列号

|指令|含义（为真）|
|---|---|
|mlt|Mod32: REG \< OPERAND|
|\!mlt|Mod32: REG \>= OPERAND|
|mgt|Mod32: REG \> OPERAND|
|\!mgt|Mod32: REG \<= OPERAND|

## 基本算术指令

算术指令允许加法、减法、乘法、除法和模（余数）运算

|指令|含义|
|---|---|
|add|REG \+= OPERAND|
|sub|REG \-= OPERAND|
|mul|REG \*= OPERAND|
|div|REG /= OPERAND|
|mod|REG %= OPERAND|

## 位运算指令

按位逻辑指令将作数和寄存器视为一组 32 位数：

|and|REG \&= OPERAND|按位与|
|---|---|---|
|or|REG \|= OPERAND|按位或|
|xor|REG ^= OPERAND|按位异或|
|shiftl|REG \<\<= OPERAND|按位左移|
|shiftr|REG \>\>= OPERAND|按位右移|

# 执行顺序

DPI 引擎同时分析所有Pat，并根据Pat在流量中出现的顺序执行它们。重置连接后，引擎将停止处理所有规则，因此，如果有两个规则可能会删除连接，则只会执行其中第一个规则，并掩盖第二个规则的可能影响。

如果两个模式可能出现在同一位置，则引擎将按定义顺序执行规则。

```XML
<rule pat="goodbye">drop "goodbye"</rule> 
<rule pat="bye">drop "bye"</rule>
```

在此示例中，第一个定义的规则将始终在第二个规则之前执行。

如果在单独的 DPI 规则中定义Pat规则，则可以通过 DSM 中的优先级控制定义顺序;较高优先级规则中的Pat将先于较低优先级的Pat在同一位置执行。

DSM的优先级控制是啥？？？

# UDP 伪连接

可以将规则分配给 UDP 流量以及 TCP 流量。UDP 流量根据定义不是面向连接的，但是，可以采用与 TCP 数据类似的方式检查相同源/目标 IP 和端口之间的请求\-响应序列。以下差异适用：

- DPI 引擎永远不会对 UDP 消息重新排序

- UDP 伪连接不能像 TCP 那样显式重置

如果规则在 UDP 伪连接上使用 drop 指令，则这些端点之间的流量将在 UDP 超时期限（默认 10 秒）内被阻止。



