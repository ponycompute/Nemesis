//! The conversation: what the operator and the agents said, and a card for each agent.

use std::time::{Duration, Instant};

use crate::engine::{Event, Scope, printable};

#[derive(Debug)]
pub struct Check {
    pub tool: String,
    pub target: String,
    pub command: String,
    /// The planner's reason for picking it, if a model did.
    pub why: String,
    pub started: Instant,
    /// How it went. `None` while it runs.
    pub result: Option<Outcome>,
}

#[derive(Debug)]
pub struct Outcome {
    /// In a few words, with the reason if the command was refused.
    pub text: String,
    pub allowed: bool,
    pub completed: bool,
    pub took: Duration,
    pub output: Vec<String>,
}

#[derive(Debug)]
pub struct Finding {
    pub severity: String,
    pub title: String,
    pub target: String,
}

/// One agent's work, shown like a subagent of the conversation.
#[derive(Debug)]
pub struct Card {
    pub agent: String,
    pub reason: String,
    pub checks: Vec<Check>,
    pub findings: Vec<Finding>,
    /// What the agent concluded.
    pub text: String,
    pub started: Instant,
    /// How long it took. `None` while it works.
    pub took: Option<Duration>,
    /// The run ended before the agent did.
    pub cut_short: bool,
}

#[derive(Debug)]
pub enum Entry {
    Operator(String),
    Orchestrator(String),
    Card(Box<Card>),
    Scope(Box<Scope>),
    Question {
        kind: String,
        text: String,
        answer: Option<bool>,
    },
    /// Something the UI itself says. `true` marks a problem.
    Note(String, bool),
}

#[derive(Debug, Default)]
pub struct Transcript {
    pub entries: Vec<Entry>,
    pub scope: Option<Scope>,
    /// The agent whose model call the run is waiting on, and since when.
    pub thinking: Option<(String, Instant)>,
    /// When the last question came.
    pub asked: Option<Instant>,
    pub done: bool,
}

impl Transcript {
    pub fn apply(&mut self, event: Event) {
        let now = Instant::now();
        self.thinking = None;
        match event {
            Event::Scope(scope) => {
                self.scope = Some(scope.clone());
                self.entries.push(Entry::Scope(Box::new(scope)));
            }
            Event::Confirm { kind, text } => {
                self.asked = Some(now);
                self.entries.push(Entry::Question {
                    kind,
                    text,
                    answer: None,
                });
            }
            Event::Thinking { agent } => self.thinking = Some((agent, now)),
            Event::AgentStarted { agent, reason } => {
                self.entries.push(Entry::Card(Box::new(Card {
                    agent,
                    reason: printable(&reason),
                    checks: Vec::new(),
                    findings: Vec::new(),
                    text: String::new(),
                    started: now,
                    took: None,
                    cut_short: false,
                })));
            }
            Event::AgentFinished { agent } => {
                if let Some(card) = self.card(&agent) {
                    card.took = Some(now - card.started);
                }
            }
            Event::CommandStarted {
                agent,
                tool,
                target,
                command,
                reason,
            } => {
                if let Some(card) = self.card(&agent) {
                    card.checks.push(Check {
                        tool: printable(&tool),
                        target: printable(&target),
                        command: printable(&command),
                        why: printable(&reason),
                        started: now,
                        result: None,
                    });
                }
            }
            Event::CommandFinished {
                agent,
                tool,
                target,
                command,
                outcome,
                allowed,
                reason,
                output,
            } => {
                let Some(card) = self.card(&agent) else {
                    return;
                };
                let command = printable(&command);
                let running = |c: &Check| c.result.is_none() && c.command == command;
                let at = card.checks.iter().position(running).unwrap_or_else(|| {
                    // The rules withhold it, so it was refused without being started.
                    card.checks.push(Check {
                        tool: printable(tool.as_deref().unwrap_or("command")),
                        target: printable(&target),
                        command: command.clone(),
                        why: String::new(),
                        started: now,
                        result: None,
                    });
                    card.checks.len() - 1
                });
                let check = &mut card.checks[at];
                check.result = Some(Outcome {
                    completed: allowed && outcome == "completed",
                    text: if reason.is_empty() {
                        printable(&outcome)
                    } else {
                        format!("{}: {}", printable(&outcome), printable(&reason))
                    },
                    allowed,
                    took: now - check.started,
                    output: output.lines().map(printable).collect(),
                });
            }
            Event::Finding {
                agent,
                severity,
                title,
                target,
            } => {
                if let Some(card) = self.card(&agent) {
                    card.findings.push(Finding {
                        severity,
                        title: printable(&title),
                        target: printable(&target),
                    });
                }
            }
            Event::Message { agent, text } => match self.card(&agent) {
                Some(card) => card.text = text,
                None => self.entries.push(Entry::Orchestrator(text)),
            },
            Event::Done {
                report,
                commands,
                blocked,
            } => {
                self.done = true;
                self.note(format!(
                    "Report saved to {report}. {commands} commands, {blocked} blocked by the \
                     rules. Ask about the results, or type /new for another engagement."
                ));
            }
            Event::Unknown => {}
        }
    }

    /// The card of an agent that is at work.
    fn card(&mut self, agent: &str) -> Option<&mut Card> {
        self.entries.iter_mut().rev().find_map(|entry| match entry {
            Entry::Card(card) if card.agent == agent && card.took.is_none() => Some(&mut **card),
            _ => None,
        })
    }

    /// The question the run waits on, if there is one.
    pub fn question(&self) -> Option<&str> {
        self.entries.iter().rev().find_map(|entry| match entry {
            Entry::Question {
                kind, answer: None, ..
            } => Some(kind.as_str()),
            _ => None,
        })
    }

    /// The question is too new for a key press to be an answer to it.
    pub fn just_asked(&self) -> bool {
        self.asked
            .is_some_and(|asked| asked.elapsed() < Duration::from_secs(1))
    }

    pub fn answer(&mut self, yes: bool) {
        for entry in &mut self.entries {
            if let Entry::Question {
                answer: answer @ None,
                ..
            } = entry
            {
                *answer = Some(yes);
            }
        }
    }

    pub fn declined(&self) -> bool {
        self.entries.iter().any(|entry| {
            matches!(entry, Entry::Question { kind, answer: Some(false), .. } if kind == "authorization")
        })
    }

    pub fn note(&mut self, text: String) {
        self.entries.push(Entry::Note(text, false));
    }

    /// The run is over, so nothing on screen may look as if it were still going.
    pub fn close(&mut self) {
        self.thinking = None;
        for entry in &mut self.entries {
            if let Entry::Card(card) = entry
                && card.took.is_none()
            {
                card.took = Some(card.started.elapsed());
                card.cut_short = true;
            }
        }
    }

    /// Findings with evidence, as pairs of severity and count. The worst come first.
    pub fn severities(&self) -> Vec<(&'static str, usize)> {
        let findings = || {
            self.entries.iter().flat_map(|entry| match entry {
                Entry::Card(card) => card.findings.as_slice(),
                _ => &[],
            })
        };
        ["critical", "high", "medium", "low", "info"]
            .into_iter()
            .map(|level| (level, findings().filter(|f| f.severity == level).count()))
            .filter(|(_, count)| *count > 0)
            .collect()
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn event(line: &str) -> Event {
        serde_json::from_str(line).unwrap()
    }

    /// A run that has reached the question before the active checks.
    pub fn sample() -> Transcript {
        let mut transcript = Transcript::default();
        for line in [
            r#"{"type":"scope","engagement":"Lab","operator":"jane","in_scope":["203.0.113.0/24"],
                "out_of_scope":["203.0.113.1"],"allow_exploitation":true,"max_intrusiveness":3}"#,
            r#"{"type":"agent_started","agent":"recon","reason":"Map the hosts first."}"#,
            r#"{"type":"command_started","agent":"recon","tool":"port_scan","target":"203.0.113.5",
                "command":"nmap -sV 203.0.113.5","reason":""}"#,
            r#"{"type":"command_finished","agent":"recon","tool":"port_scan","target":"203.0.113.5",
                "command":"nmap -sV 203.0.113.5","outcome":"completed","allowed":true,"reason":"",
                "output":"443/tcp open https\nService detection performed"}"#,
            r#"{"type":"finding","agent":"recon","severity":"high","title":"Heartbleed",
                "target":"203.0.113.5:443"}"#,
            r#"{"type":"command_finished","agent":"recon","tool":"web_scan","target":"203.0.113.5",
                "command":"nikto","outcome":"blocked","allowed":false,"reason":"intensity 3",
                "output":""}"#,
            r#"{"type":"message","agent":"recon","text":"One TLS host is worth a closer look."}"#,
            r#"{"type":"agent_finished","agent":"recon"}"#,
            r#"{"type":"agent_started","agent":"exploit","reason":""}"#,
            r#"{"type":"confirm","kind":"exploitation","text":"Run the active checks?"}"#,
        ] {
            transcript.apply(event(line));
        }
        transcript
    }

    fn cards(transcript: &Transcript) -> Vec<&Card> {
        let entries = transcript.entries.iter();
        entries
            .filter_map(|entry| match entry {
                Entry::Card(card) => Some(&**card),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn work_lands_on_the_agents_card() {
        let transcript = sample();
        let recon = cards(&transcript)[0];
        assert!(recon.took.is_some());
        assert_eq!(recon.checks.len(), 2);
        let [scan, nikto] = [0, 1].map(|i| recon.checks[i].result.as_ref().unwrap());
        assert!(scan.completed && scan.output.len() == 2);
        assert!(!nikto.allowed && nikto.text == "blocked: intensity 3");
        assert_eq!(recon.text, "One TLS host is worth a closer look.");
        assert_eq!(transcript.severities(), [("high", 1)]);
    }

    #[test]
    fn a_question_stays_open_until_it_is_answered() {
        let mut transcript = sample();
        assert_eq!(transcript.question(), Some("exploitation"));
        transcript.answer(false);
        assert_eq!(transcript.question(), None);
        assert!(!transcript.declined()); // the engagement itself was not declined
    }

    #[test]
    fn a_reply_during_a_phase_is_part_of_the_conversation() {
        let mut transcript = sample();
        transcript.apply(event(
            r#"{"type":"message","agent":"orchestrator","text":"Noted."}"#,
        ));
        assert!(matches!(transcript.entries.last(), Some(Entry::Orchestrator(t)) if t == "Noted."));
    }

    #[test]
    fn nothing_looks_busy_after_the_run_has_ended() {
        let mut transcript = sample();
        transcript.apply(event(r#"{"type":"thinking","agent":"exploit"}"#));
        assert!(transcript.thinking.is_some());
        transcript.close();
        assert!(transcript.thinking.is_none());
        assert!(cards(&transcript)[1].cut_short && !cards(&transcript)[0].cut_short);
    }
}
