use crate::ctrl;
use rayui::prelude::*;
use rayui::shell::Page;
use serde_json::{json, Value};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Route {
    Home,
    Subscribe,
    Qr,
    Nodes,
}

#[derive(Clone)]
enum Msg {
    OpenSubscribe,
    OpenKeyboard,
    Edit(KeyboardMsg),
    QrStart,
    QrStop,
    Refresh,
    TestLatency,
    OpenNodes,
    SelectNode(usize),
    ToggleGlobal,
    Back,
    Done(Result<Value, String>),
}

struct Settings {
    status: Option<Value>,
    nodes: Vec<String>,
    latencies: Vec<i64>,
    selected: usize,
    route: Route,
    keyboard: Option<Keyboard>,
    work: Option<Receiver<Result<Value, String>>>,
    toast: Option<(String, f64)>,
    last_poll: f64,
    last_qr_poll: f64,
    last_test_poll: f64,
    last_clock: f64,
    testing: bool,
    test_done: usize,
    test_total: usize,
    qr_path: Option<String>,
    qr_url: String,
}

fn tr(en: &'static str, zh: &'static str) -> &'static str {
    if Strings::current() == Strings::ZH {
        zh
    } else {
        en
    }
}

fn str_field(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

fn bool_field(v: &Value, key: &str) -> bool {
    v.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn usize_field(v: &Value, key: &str) -> usize {
    v.get(key).and_then(Value::as_u64).unwrap_or(0) as usize
}

impl Settings {
    fn new() -> Self {
        Self {
            status: None,
            nodes: Vec::new(),
            latencies: Vec::new(),
            selected: 0,
            route: Route::Home,
            keyboard: None,
            work: None,
            toast: None,
            last_poll: -100.0,
            last_qr_poll: -100.0,
            last_test_poll: -100.0,
            last_clock: -100.0,
            testing: false,
            test_done: 0,
            test_total: 0,
            qr_path: None,
            qr_url: String::new(),
        }
    }

    fn send(&mut self, req: Value) {
        if self.work.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.work = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(ctrl::call(req));
        });
    }

    fn seed_text() -> Vec<String> {
        [
            "XRay Global Proxy",
            "Subscription URL",
            "Refresh subscription",
            "Select node",
            "Global transparent proxy",
            "Back",
            "Fn  Exit",
            "Running",
            "Stopped",
            "On",
            "Off",
            "Current node",
            "Nodes",
            "Mode",
            "Subscribe first",
            "Scan QR code (LAN)",
            "No typing on handheld",
            "Enter manually",
            "Current URL",
            "Scan to import",
            "Scan with your phone, then paste the subscription link",
            "Waiting for phone...",
            "Cancel",
            "Subscription imported",
            "QR session expired",
            "Test latency & sort",
            "Testing latency...",
            "Latency test done",
            "Timeout",
            "XRay 全局代理",
            "订阅链接",
            "刷新订阅",
            "选择节点",
            "全局透明代理",
            "返回",
            "运行中",
            "已停止",
            "已开启",
            "已关闭",
            "当前节点",
            "节点数",
            "模式",
            "请先导入订阅链接",
            "局域网扫码输入",
            "免手打，手机粘贴提交",
            "手动输入链接",
            "当前订阅链接",
            "扫码导入订阅",
            "手机扫码打开网页，粘贴订阅链接",
            "等待手机提交...",
            "取消",
            "订阅已导入",
            "二维码已过期",
            "测试延迟并排序",
            "正在测试延迟...",
            "延迟测试完成，已按延迟排序",
            "超时",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect()
    }

    fn home_view(&self) -> Page<Msg> {
        let st = self.status.clone().unwrap_or_else(|| json!({}));
        let running = bool_field(&st, "running");
        let global = bool_field(&st, "global");
        let mode = str_field(&st, "mode");
        let node = str_field(&st, "node");
        let count = usize_field(&st, "node_count");
        let error = str_field(&st, "last_error");
        let busy = self.work.is_some();

        let uptime = if running {
            let started = st.get("started_at").and_then(Value::as_i64).unwrap_or(0);
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let secs = (now - started).max(0);
            format!("{:02}:{:02}:{:02}", secs / 3600, (secs % 3600) / 60, secs % 60)
        } else {
            "-".to_string()
        };
        let mode_label = match mode.as_str() {
            "tun" => "TUN",
            "redirect" => "NAT",
            "" => "-",
            other => other,
        };

        let mut rows = vec![
            list_row(tr("Status", "运行状态"))
                .value(if running { tr("Running", "运行中") } else { tr("Stopped", "已停止") }),
            list_row(tr("Connected time", "已连接时长")).value(uptime),
            list_row(tr("Global transparent proxy", "全局透明代理"))
                .value(if global { tr("On", "已开启") } else { tr("Off", "已关闭") }),
            list_row(tr("Mode", "模式")).value(mode_label),
            list_row(tr("Current node", "当前节点"))
                .value(if node.is_empty() { "-" } else { &node }),
            list_row(tr("Nodes", "节点数")).value(format!("{}", count)),
        ];
        if !error.is_empty() {
            rows.push(list_row(tr("Error", "错误")).value(error));
        }
        rows.push(
            list_row(tr("Subscription URL", "订阅链接"))
                .chevron()
                .on_press(Msg::OpenSubscribe),
        );
        let refresh = list_row(tr("Refresh subscription", "刷新订阅")).on_press(Msg::Refresh);
        rows.push(if busy { refresh.trailing(Trailing::Spinner) } else { refresh });
        rows.push(
            list_row(tr("Select node", "选择节点"))
                .chevron()
                .on_press(Msg::OpenNodes),
        );
        let test_row = list_row(if self.testing {
            format!(
                "{} {}/{}",
                tr("Testing latency...", "正在测试延迟..."),
                self.test_done,
                self.test_total
            )
        } else {
            tr("Test latency & sort", "测试延迟并排序").to_string()
        })
        .on_press(Msg::TestLatency);
        rows.push(if self.testing {
            test_row.trailing(Trailing::Spinner)
        } else {
            test_row
        });
        rows.push(
            list_row(tr("Global transparent proxy", "全局透明代理"))
                .with_switch(global)
                .on_press(Msg::ToggleGlobal),
        );

        let body = column([
            column(rows).gap(5.0).pad(6.0).fill().scroll(),
            text(tr("Fn  Exit", "Fn  退出"))
                .style(Type::Caption)
                .role(Role::OnSurfaceVariant),
        ])
        .gap(6.0)
        .fill();
        page(tr("XRay Global Proxy", "XRay 全局代理")).body(body)
    }

    fn subscribe_view(&self) -> Page<Msg> {
        let current = str_field(self.status.as_ref().unwrap_or(&json!({})), "subscription_url");
        let mut rows = vec![
            list_row(tr("Scan QR code (LAN)", "局域网扫码输入"))
                .detail(tr("No typing on handheld", "免手打，手机粘贴提交"))
                .chevron()
                .on_press(Msg::QrStart),
            list_row(tr("Enter manually", "手动输入链接"))
                .chevron()
                .on_press(Msg::OpenKeyboard),
        ];
        if !current.is_empty() {
            rows.push(list_row(tr("Current URL", "当前订阅链接")).detail(current));
        }
        let body = column([
            column(rows).gap(5.0).pad(6.0).fill().scroll(),
            text(tr("B  Back", "B  返回"))
                .style(Type::Caption)
                .role(Role::OnSurfaceVariant),
        ])
        .gap(6.0)
        .fill();
        page(tr("Subscription URL", "订阅链接"))
            .body(body)
            .on_back(Msg::Back)
    }

    fn qr_view(&self) -> Page<Msg> {
        let mut parts: Vec<Element<Msg>> = Vec::new();
        if let Some(path) = &self.qr_path {
            parts.push(
                image(path.as_str())
                    .aspect(1.0)
                    .width(Size::Fixed(260.0))
                    .height(Size::Fixed(260.0))
                    .center(),
            );
        } else {
            parts.push(
                text(tr("Waiting for phone...", "等待手机提交..."))
                    .center(),
            );
        }
        parts.push(
            text(tr(
                "Scan with your phone, then paste the subscription link",
                "手机扫码打开网页，粘贴订阅链接",
            ))
            .style(Type::Body)
            .center()
            .wrap(),
        );
        if !self.qr_url.is_empty() {
            parts.push(
                text(self.qr_url.clone())
                    .style(Type::Caption)
                    .role(Role::OnSurfaceVariant)
                    .center()
                    .wrap(),
            );
        }
        parts.push(
            list_row(tr("Cancel", "取消"))
                .on_press(Msg::QrStop),
        );
        parts.push(
            text(tr("B  Back", "B  返回"))
                .style(Type::Caption)
                .role(Role::OnSurfaceVariant),
        );
        let body = column(parts).gap(10.0).pad(8.0).fill().scroll();
        page(tr("Scan to import", "扫码导入订阅"))
            .body(body)
            .on_back(Msg::QrStop)
    }

    fn nodes_view(&self) -> Page<Msg> {
        let mut rows = Vec::new();
        if self.nodes.is_empty() {
            rows.push(list_row(tr("Subscribe first", "请先导入订阅链接")));
        }
        for (i, name) in self.nodes.iter().enumerate() {
            let ms = self.latencies.get(i).copied().unwrap_or(-1);
            let label = if ms >= 0 {
                format!("{}. {}  {} ms", i + 1, name, ms)
            } else {
                format!("{}. {}  {}", i + 1, name, tr("Timeout", "超时"))
            };
            rows.push(
                list_row(label)
                    .checked(i == self.selected)
                    .on_press(Msg::SelectNode(i)),
            );
        }
        let test_row = list_row(if self.testing {
            format!(
                "{} {}/{}",
                tr("Testing latency...", "正在测试延迟..."),
                self.test_done,
                self.test_total
            )
        } else {
            tr("Test latency & sort", "测试延迟并排序").to_string()
        })
        .on_press(Msg::TestLatency);
        rows.push(if self.testing {
            test_row.trailing(Trailing::Spinner)
        } else {
            test_row
        });
        let body = column([
            column(rows).gap(5.0).pad(6.0).fill().scroll(),
            text(tr("B  Back", "B  返回"))
                .style(Type::Caption)
                .role(Role::OnSurfaceVariant),
        ])
        .gap(6.0)
        .fill();
        page(tr("Select node", "选择节点"))
            .body(body)
            .on_back(Msg::Back)
    }
}

impl App for Settings {
    type Msg = Msg;

    fn title(&self) -> String {
        tr("XRay Global Proxy", "XRay 全局代理").into()
    }

    fn sounds(&self) -> bool {
        false
    }

    fn seed_text(&self) -> Vec<String> {
        Self::seed_text()
    }

    fn view(&self) -> Element<Msg> {
        let mut p = match self.route {
            Route::Home => self.home_view(),
            Route::Subscribe => self.subscribe_view(),
            Route::Qr => self.qr_view(),
            Route::Nodes => self.nodes_view(),
        };
        if let Some((msg, since)) = &self.toast {
            p = p.overlay(Some(toast(msg.clone(), since.to_bits())));
        }
        if let Some(kb) = &self.keyboard {
            p = p.overlay(Some(kb.view(Msg::Edit)));
        }
        p.into()
    }

    fn update(&mut self, msg: Msg, cx: &mut Cx) {
        match msg {
            Msg::OpenSubscribe => {
                self.route = Route::Subscribe;
            }
            Msg::OpenKeyboard => {
                let url = str_field(self.status.as_ref().unwrap_or(&json!({})), "subscription_url");
                let title = tr("Subscription URL", "订阅链接");
                self.keyboard = Some(Keyboard::new(title, url).max_len(2048));
            }
            Msg::QrStart => {
                self.route = Route::Qr;
                self.qr_path = None;
                self.qr_url.clear();
                self.last_qr_poll = cx.now;
                self.send(json!({"cmd": "qr_start"}));
            }
            Msg::QrStop => {
                self.route = Route::Subscribe;
                self.qr_path = None;
                self.qr_url.clear();
                self.send(json!({"cmd": "qr_stop"}));
            }
            Msg::Edit(key) => {
                if let Some(kb) = &mut self.keyboard {
                    if let Some(event) = kb.update(key) {
                        self.keyboard = None;
                        if let KeyboardEvent::Submit(value) = event {
                            self.send(json!({"cmd": "set_subscription", "url": value}));
                        }
                    }
                }
            }
            Msg::Refresh => {
                self.send(json!({"cmd": "refresh"}));
            }
            Msg::TestLatency => {
                if self.work.is_some() {
                    return;
                }
                self.testing = true;
                self.test_done = 0;
                self.last_test_poll = cx.now;
                self.send(json!({"cmd": "test_latency"}));
            }
            Msg::OpenNodes => {
                self.route = Route::Nodes;
                self.send(json!({"cmd": "nodes"}));
            }
            Msg::SelectNode(index) => {
                self.route = Route::Home;
                self.send(json!({"cmd": "select_node", "index": index}));
            }
            Msg::ToggleGlobal => {
                let enabled = !bool_field(self.status.as_ref().unwrap_or(&json!({})), "global");
                self.send(json!({"cmd": "set_global", "enabled": enabled}));
            }
            Msg::Back => {
                self.route = match self.route {
                    Route::Qr => {
                        self.qr_path = None;
                        self.qr_url.clear();
                        self.send(json!({"cmd": "qr_stop"}));
                        Route::Subscribe
                    }
                    Route::Nodes | Route::Subscribe => Route::Home,
                    Route::Home => Route::Home,
                };
            }
            Msg::Done(result) => {
                self.last_poll = cx.now;
                match result {
                    Ok(v) => {
                        if let Some(qr) = v.get("qr_path").and_then(Value::as_str) {
                            self.qr_path = Some(qr.to_string());
                            self.qr_url = str_field(&v, "url");
                            return;
                        }
                        if v.get("active").is_some() {
                            if bool_field(&v, "done") {
                                let msg = str_field(&v, "message");
                                let text = if bool_field(&v, "success") {
                                    if msg.is_empty() {
                                        tr("Subscription imported", "订阅已导入").to_string()
                                    } else {
                                        format!("{}: {}", tr("Subscription imported", "订阅已导入"), msg)
                                    }
                                } else {
                                    format!("{}: {}", tr("Failed", "失败"), str_field(&v, "error"))
                                };
                                self.qr_path = None;
                                self.qr_url.clear();
                                self.route = Route::Home;
                                self.toast = Some((text, cx.now));
                                self.send(json!({"cmd": "status"}));
                            } else if bool_field(&v, "expired") && self.route == Route::Qr {
                                self.qr_path = None;
                                self.qr_url.clear();
                                self.route = Route::Subscribe;
                                self.toast = Some((tr("QR session expired", "二维码已过期").into(), cx.now));
                            }
                            return;
                        }
                        if v.get("started").is_some() {
                            if !bool_field(&v, "ok") {
                                self.testing = false;
                                self.toast = Some((
                                    format!("{}: {}", tr("Failed", "失败"), str_field(&v, "error")),
                                    cx.now,
                                ));
                            } else {
                                self.test_total = usize_field(&v, "total");
                            }
                            return;
                        }
                        if v.get("running").is_some() && v.get("total").is_some() {
                            let running = bool_field(&v, "running");
                            self.test_done = usize_field(&v, "done");
                            self.test_total = usize_field(&v, "total");
                            if !running {
                                if self.testing {
                                    self.toast = Some((
                                        tr("Latency test done", "延迟测试完成，已按延迟排序").into(),
                                        cx.now,
                                    ));
                                    self.send(json!({"cmd": "nodes"}));
                                }
                                self.testing = false;
                            }
                            return;
                        }
                        if let Some(nodes) = v.get("nodes").and_then(Value::as_array) {
                            self.nodes = nodes.iter().map(|n| n.to_string()).collect();
                            self.latencies = v
                                .get("latencies")
                                .and_then(Value::as_array)
                                .map(|a| a.iter().map(|x| x.as_i64().unwrap_or(-1)).collect())
                                .unwrap_or_default();
                            self.selected = v.get("selected").and_then(Value::as_u64).unwrap_or(0) as usize;
                        }
                        if let Some(st) = v.get("status") {
                            self.status = Some(st.clone());
                        } else if v.get("cmd").is_none() && v.get("engine").is_some() {
                            self.status = Some(v.clone());
                        }
                        if let Some(err) = v.get("error").and_then(Value::as_str) {
                            if !err.is_empty() {
                                self.toast = Some((format!("{}: {}", tr("Failed", "失败"), err), cx.now));
                            }
                        }
                        if self.route == Route::Nodes && v.get("nodes").is_some() {
                            self.send(json!({"cmd": "status"}));
                        }
                    }
                    Err(e) => {
                        self.toast = Some((format!("{}: {}", tr("Failed", "失败"), e), cx.now));
                    }
                }
            }
        }
    }

    fn tick(&mut self, cx: &mut Cx) -> bool {
        let mut changed = false;
        if let Some(rx) = &self.work {
            match rx.try_recv() {
                Ok(res) => {
                    self.work = None;
                    self.update(Msg::Done(res), cx);
                    changed = true;
                }
                Err(TryRecvError::Disconnected) => {
                    self.work = None;
                    self.toast = Some((tr("Service stopped", "后台服务已停止").into(), cx.now));
                    changed = true;
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        if self.route == Route::Qr && self.work.is_none() && cx.now - self.last_qr_poll >= 1.5 {
            self.send(json!({"cmd": "qr_status"}));
            self.last_qr_poll = cx.now;
        } else if self.testing
            && self.work.is_none()
            && cx.now - self.last_test_poll >= 1.5
        {
            self.send(json!({"cmd": "test_status"}));
            self.last_test_poll = cx.now;
        } else if self.work.is_none()
            && self.keyboard.is_none()
            && self.route != Route::Qr
            && !self.testing
            && cx.now - self.last_poll >= 3.0
        {
            self.send(json!({"cmd": "status"}));
            self.last_poll = cx.now;
        }
        if self.toast.as_ref().is_some_and(|(_, since)| cx.now - since >= 4.0) {
            self.toast = None;
            changed = true;
        }
        // Re-render once per second so the connected-time counter ticks live.
        if self.route == Route::Home
            && self.status.as_ref().is_some_and(|st| bool_field(st, "running"))
            && cx.now - self.last_clock >= 1.0
        {
            self.last_clock = cx.now;
            changed = true;
        }
        changed
    }
}

pub fn run() {
    rayui::run(Settings::new());
}
