/*
   OxiRush
   Copyright 2025-2026 Valentin D'Emmanuele

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

   http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

//! A row of the tables of timers of clause 10 of TS 24.501 and TS 24.301.
//! The rows themselves are `TIMERS` of [`crate::nas_5gs`] and of
//! [`crate::nas_eps`].

/// The side that runs a timer: the UE, or the network (the AMF or the SMF in
/// 5GS, the MME in EPS). Each table of clause 10 has the timers of one side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimerSide {
    /// The UE: tables 10.2.1 and 10.3.1.
    Ue,
    /// The network: tables 10.2.2 and 10.3.2.
    Network,
}

/// A timer of mobility or session management, as a row of its table in
/// clause 10 of TS 24.501 or TS 24.301 gives it: its name, its side and its
/// value.
///
/// The value of a row is in seconds, as the table gives it outside the cases
/// that it names. It is `None` where the value is the network's (T3513 is
/// network dependent, T3584 is provided by the network), where a note
/// derives it from another timer (the mobile reachable timer is 4 minutes
/// more than T3512, TS 24.501 table 10.2.2 NOTE 1), and where the table gives
/// none (the back-off timer). Where the value column names a note, the value
/// of the note is the row's: 12 hours for T3444 and T3445, outside the case
/// of a UE that keeps the time left on a timer of TS 24.008 (TS 24.301 table
/// 10.2.1 NOTE 11 and NOTE 12). The values that a clause computes in NB-N1
/// and NB-S1 mode, and a range that a note allows to an implementation, are
/// neither the value nor a case.
///
/// ```
/// use oxirush_nas::nas_5gs::{TIMERS, TimerCase, TimerSide};
///
/// let t3510 = TIMERS.iter().find(|timer| timer.name == "T3510").unwrap();
/// assert_eq!((t3510.side, t3510.seconds, t3510.default), (TimerSide::Ue, Some(15), false));
/// assert_eq!(t3510.table, "TS 24.501 table 10.2.1");
/// let satellite = TimerCase { when: "access via a satellite NG-RAN cell", seconds: 27 };
/// assert_eq!(t3510.cases[1], satellite);
///
/// // T3512 is 54 minutes unless the network gives another value
/// let t3512 = TIMERS.iter().find(|timer| timer.name == "T3512").unwrap();
/// assert_eq!((t3512.seconds, t3512.default), (Some(54 * 60), true));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timer {
    /// The name of the timer, "T3510", or the words of its row where it has
    /// no T number: "Mobile reachable timer".
    pub name: &'static str,
    /// The side that runs it.
    pub side: TimerSide,
    /// Its value, in seconds, outside the cases of [`Timer::cases`]; `None`
    /// where the network provides it or the table gives no number.
    pub seconds: Option<u32>,
    /// Whether the table gives the value as a default: one that the network
    /// may replace, as T3512, or the UE by a value of its own, as T3525.
    pub default: bool,
    /// The other values that the row names, each with its case.
    pub cases: &'static [TimerCase],
    /// The table of the row: "TS 24.501 table 10.2.1".
    pub table: &'static str,
}

/// A value that a row of a table of timers gives for a case of its own: a
/// mode of the UE, an access, or a case of a clause.
///
/// `when` has the words of the table: "WB-N1/CE mode", "access via a
/// satellite NG-RAN cell", "case h) in clause 5.6.1.1". A value of a
/// satellite NG-RAN cell is for an NR(MEO) or NR(GEO) cell alone (TS 24.501
/// table 10.2.1 NOTE 12). In EPS, a satellite E-UTRAN access of a MEO or GEO
/// type takes the value of WB-S1/CE mode (TS 24.301 table 10.2.1 NOTE 17). A
/// case is a default where its row is one, and the value of T3540 for a
/// satellite NG-RAN cell is one too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimerCase {
    /// The case, in the words of the table.
    pub when: &'static str,
    /// The value in that case, in seconds.
    pub seconds: u32,
}

/// The value of a row of a table: its seconds, and whether they are a
/// default.
pub(crate) struct Value(Option<u32>, bool);

/// A value of so many seconds.
pub(crate) const fn seconds(seconds: u32) -> Value {
    Value(Some(seconds), false)
}

/// A default of so many seconds.
pub(crate) const fn default(seconds: u32) -> Value {
    Value(Some(seconds), true)
}

/// No value: the network's, derived from another timer, or none.
pub(crate) const NONE: Value = Value(None, false);

/// A value for a case of the row.
pub(crate) const fn case(when: &'static str, seconds: u32) -> TimerCase {
    TimerCase { when, seconds }
}

/// A row of the table `table`, of the timers of `side`.
pub(crate) const fn row(
    table: &'static str,
    side: TimerSide,
    name: &'static str,
    value: Value,
    cases: &'static [TimerCase],
) -> Timer {
    let Value(seconds, default) = value;
    Timer {
        name,
        side,
        seconds,
        default,
        cases,
        table,
    }
}
