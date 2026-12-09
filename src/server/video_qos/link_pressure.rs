use std::collections::VecDeque;

/// Configuration for distinguishing congestion-induced packet loss from uncorrelated
/// random wireless/WAN packet loss via Pearson correlation between burst send volume
/// and observed loss/delay deltas.
#[derive(Debug, Clone, Copy)]
pub struct LinkPressureConfig {
    pub enter_threshold_r: f64,
    pub keep_threshold_r: f64,
    pub min_pressure_loss_rate: f64,
    pub min_groups: usize,
    pub min_group_sent_count: u32,
    pub min_window_total_sent: u32,
    pub min_sent_std: f64,
    pub enter_confirm_observations: u32,
    pub clear_confirm_observations: u32,
    pub window_groups: usize,
}

impl Default for LinkPressureConfig {
    fn default() -> Self {
        Self {
            enter_threshold_r: 0.6,
            keep_threshold_r: 0.5,
            min_pressure_loss_rate: 0.015,
            min_groups: 14,
            min_group_sent_count: 10,
            min_window_total_sent: 200,
            min_sent_std: 2.5,
            enter_confirm_observations: 6,
            clear_confirm_observations: 8,
            window_groups: 24,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PacketGroupSample {
    pub sent_packets: u32,
    pub lost_packets: u32,
    pub delay_delta_ms: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkPressureState {
    /// Loss is absent or uncorrelated with send bursts (random link noise -> prefer FEC/RTX over bitrate cut).
    Uncongested,
    /// Loss/delay correlates strongly with send bursts -> real bottleneck saturation (apply rate backoff).
    Congested,
}

/// Sliding-window Pearson correlation detector for separating random loss from link saturation.
#[derive(Debug, Clone)]
pub struct LinkPressureDetector {
    cfg: LinkPressureConfig,
    groups: VecDeque<PacketGroupSample>,
    state: LinkPressureState,
    enter_streak: u32,
    clear_streak: u32,
    last_r: f64,
    last_loss_rate: f64,
    warmed_up: bool,
}

impl Default for LinkPressureDetector {
    fn default() -> Self {
        Self::new(LinkPressureConfig::default())
    }
}

impl LinkPressureDetector {
    pub fn new(cfg: LinkPressureConfig) -> Self {
        Self {
            cfg,
            groups: VecDeque::with_capacity(cfg.window_groups),
            state: LinkPressureState::Uncongested,
            enter_streak: 0,
            clear_streak: 0,
            last_r: 0.0,
            last_loss_rate: 0.0,
            warmed_up: false,
        }
    }

    #[allow(dead_code)]
    pub fn state(&self) -> LinkPressureState {
        self.state
    }

    #[allow(dead_code)]
    pub fn last_pearson_r(&self) -> f64 {
        self.last_r
    }

    #[allow(dead_code)]
    pub fn last_loss_rate(&self) -> f64 {
        self.last_loss_rate
    }

    #[allow(dead_code)]
    pub fn is_warmed_up(&self) -> bool {
        self.warmed_up
    }

    /// Returns `true` when the detector has enough window history, observes measurable
    /// packet loss (>= `min_pressure_loss_rate`), and has confirmed that the loss is
    /// uncorrelated with send bursts (`Uncongested`).
    ///
    /// Returns `false` during warmup and during zero-loss pure bufferbloat queueing so
    /// delay-based QoS backoff is never suppressed unless uncorrelated loss is proven.
    pub fn has_confirmed_uncorrelated_loss(&self) -> bool {
        self.warmed_up
            && self.state == LinkPressureState::Uncongested
            && self.last_loss_rate >= self.cfg.min_pressure_loss_rate
    }

    /// Returns `true` when observed packet loss should NOT trigger a bitrate backoff because
    /// the detector has not confirmed genuine burst-correlated link pressure.
    #[allow(dead_code)]
    pub fn should_ignore_random_loss(&self) -> bool {
        self.state == LinkPressureState::Uncongested
    }

    pub fn observe(&mut self, sample: PacketGroupSample) -> LinkPressureState {
        if sample.sent_packets < self.cfg.min_group_sent_count {
            return self.state;
        }
        if self.groups.len() >= self.cfg.window_groups {
            self.groups.pop_front();
        }
        self.groups.push_back(sample);

        if self.groups.len() < self.cfg.min_groups {
            self.warmed_up = false;
            return self.state;
        }
        let total_sent: u32 = self.groups.iter().map(|g| g.sent_packets).sum();
        if total_sent < self.cfg.min_window_total_sent {
            self.warmed_up = false;
            return self.state;
        }
        self.warmed_up = true;
        let total_lost: u32 = self.groups.iter().map(|g| g.lost_packets).sum();
        let loss_rate = total_lost as f64 / total_sent as f64;
        self.last_loss_rate = loss_rate;

        let r_loss = self.pearson(|g| g.sent_packets as f64, |g| g.lost_packets as f64);
        let r_delay = self.pearson(|g| g.sent_packets as f64, |g| g.delay_delta_ms.max(0.0));
        let r = r_loss.max(r_delay);
        self.last_r = r;

        match self.state {
            LinkPressureState::Uncongested => {
                if loss_rate >= self.cfg.min_pressure_loss_rate && r >= self.cfg.enter_threshold_r {
                    self.enter_streak = self.enter_streak.saturating_add(1);
                    if self.enter_streak >= self.cfg.enter_confirm_observations {
                        self.state = LinkPressureState::Congested;
                        self.enter_streak = 0;
                        self.clear_streak = 0;
                    }
                } else {
                    self.enter_streak = 0;
                }
            }
            LinkPressureState::Congested => {
                let sample_clean = sample.lost_packets == 0 && sample.delay_delta_ms <= 0.0;
                if sample_clean
                    || loss_rate < self.cfg.min_pressure_loss_rate
                    || r < self.cfg.keep_threshold_r
                {
                    self.clear_streak = self.clear_streak.saturating_add(1);
                    if self.clear_streak >= self.cfg.clear_confirm_observations {
                        self.state = LinkPressureState::Uncongested;
                        self.clear_streak = 0;
                        self.enter_streak = 0;
                    }
                } else {
                    self.clear_streak = 0;
                }
            }
        }
        self.state
    }

    fn pearson<FX, FY>(&self, fx: FX, fy: FY) -> f64
    where
        FX: Fn(&PacketGroupSample) -> f64,
        FY: Fn(&PacketGroupSample) -> f64,
    {
        let n = self.groups.len() as f64;
        if n < 2.0 {
            return 0.0;
        }
        let mean_x = self.groups.iter().map(&fx).sum::<f64>() / n;
        let mean_y = self.groups.iter().map(&fy).sum::<f64>() / n;
        let mut cov = 0.0;
        let mut var_x = 0.0;
        let mut var_y = 0.0;
        for g in &self.groups {
            let dx = fx(g) - mean_x;
            let dy = fy(g) - mean_y;
            cov += dx * dy;
            var_x += dx * dx;
            var_y += dy * dy;
        }
        let std_x = (var_x / n).sqrt();
        if std_x < self.cfg.min_sent_std || var_y <= 1e-12 {
            return 0.0;
        }
        let denom = (var_x * var_y).sqrt();
        if denom <= 1e-12 {
            0.0
        } else {
            (cov / denom).clamp(-1.0, 1.0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uncorrelated_random_wireless_loss_does_not_trigger_congestion() {
        let mut det = LinkPressureDetector::new(LinkPressureConfig::default());
        // High burst variation (10..50 packets) with constant/anti-correlated 4% random loss.
        for i in 0..40u32 {
            let sent = if i % 2 == 0 { 15 } else { 45 };
            let lost = if i % 3 == 0 { 2 } else { 1 };
            let st = det.observe(PacketGroupSample {
                sent_packets: sent,
                lost_packets: lost,
                delay_delta_ms: 0.0,
            });
            assert_eq!(st, LinkPressureState::Uncongested);
            assert!(det.should_ignore_random_loss());
        }
    }

    #[test]
    fn burst_correlated_congestion_triggers_and_recovers_with_hysteresis() {
        let mut det = LinkPressureDetector::new(LinkPressureConfig::default());
        // Loss scales linearly with burst size -> strong positive Pearson r (> 0.9).
        for i in 0..25u32 {
            let sent = 12 + (i % 6) * 10;
            let lost = (sent / 12).max(1);
            let delay_delta_ms = (sent as f64 - 12.0) * 0.8;
            det.observe(PacketGroupSample {
                sent_packets: sent,
                lost_packets: lost,
                delay_delta_ms,
            });
        }
        assert_eq!(det.state(), LinkPressureState::Congested);
        assert!(!det.should_ignore_random_loss());
        assert!(det.last_pearson_r() >= 0.6);

        // Once link drains (zero loss, zero delay growth), hysteresis clears after 8 observations.
        for i in 0..8u32 {
            let sent = 15 + (i % 4) * 8;
            det.observe(PacketGroupSample {
                sent_packets: sent,
                lost_packets: 0,
                delay_delta_ms: 0.0,
            });
        }
        assert_eq!(det.state(), LinkPressureState::Uncongested);
    }

    #[test]
    fn zero_loss_bufferbloat_and_warmup_never_suppress_delay_qos() {
        let mut det = LinkPressureDetector::default();
        // During warmup (< min_groups), never suppress delay-based backoff.
        for i in 0..5u32 {
            det.observe(PacketGroupSample {
                sent_packets: 20 + (i % 3) * 10,
                lost_packets: 1,
                delay_delta_ms: 15.0,
            });
            assert!(!det.is_warmed_up());
            assert!(!det.has_confirmed_uncorrelated_loss());
        }
        // Even after warmup, zero-loss bufferbloat must NOT suppress delay-based backoff.
        for i in 0..20u32 {
            det.observe(PacketGroupSample {
                sent_packets: 15 + (i % 4) * 10,
                lost_packets: 0,
                delay_delta_ms: 25.0,
            });
        }
        assert!(det.is_warmed_up());
        assert!(!det.has_confirmed_uncorrelated_loss());
    }
}
