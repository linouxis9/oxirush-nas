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

/// The side that runs a timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimerSide {
    /// The UE.
    Ue,
    /// The network: the AMF or the SMF in 5G, the MME in 4G.
    Network,
}

/// A timer of clause 10 of TS 24.501 or TS 24.301: its name, its side and its
/// value.
///
/// ```
/// use oxirush_nas::nas_5gs::{TIMERS, TimerCase, TimerSide};
///
/// let timer = |name| TIMERS.iter().find(|timer| timer.name == name).ok_or("no such timer");
/// let t3510 = timer("T3510")?;
/// assert_eq!((t3510.side, t3510.seconds, t3510.default), (TimerSide::Ue, Some(15), false));
/// assert_eq!(t3510.table, "TS 24.501 table 10.2.1");
/// let satellite = TimerCase { when: "access via a satellite NG-RAN cell", seconds: 27 };
/// assert_eq!(t3510.cases[1], satellite);
///
/// // T3512 is 54 minutes unless the network gives another value
/// let t3512 = timer("T3512")?;
/// assert_eq!((t3512.seconds, t3512.default), (Some(54 * 60), true));
/// # Ok::<(), &str>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timer {
    /// The name, such as "T3510". A timer without a number has the words of the
    /// table, such as "Mobile reachable timer".
    pub name: &'static str,
    /// The side that runs the timer.
    pub side: TimerSide,
    /// The value in seconds.
    ///
    /// It is `None` if the network chooses the value, if the value depends on
    /// another timer, or if the table has none. The mobile reachable timer
    /// depends on T3512: it is 4 minutes longer. The values of NB-N1 and NB-S1
    /// mode are not here, because a clause computes them.
    pub seconds: Option<u32>,
    /// Whether the network or the UE can use another value.
    pub default: bool,
    /// Other values, for special cases.
    pub cases: &'static [TimerCase],
    /// The table that lists the timer, such as "TS 24.501 table 10.2.1".
    pub table: &'static str,
}

/// The value of a timer in a special case.
///
/// A value for a satellite NG-RAN cell holds for medium and geostationary
/// orbits only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimerCase {
    /// The case, in the words of the table, such as "WB-N1/CE mode".
    pub when: &'static str,
    /// The value in seconds.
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
