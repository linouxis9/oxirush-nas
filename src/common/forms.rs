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

//! The forms of a member of a struct that its type alone does not give, as
//! [`readable!`](crate::common::readable::readable) names them: each module
//! has `shown`, `read` and `missing` for the type of the member,
//! which a form may not need all of.
#![allow(dead_code)]

/// A PLMN identity as its text, `208-93`.
pub(crate) mod plmn {
    /// What the form takes, of a member `member` of any type.
    pub(crate) const fn takes_member<S, T>(
        _member: fn(&S) -> &T,
    ) -> &'static oxirush_utils::tree::Takes {
        of(core::marker::PhantomData::<T>)
    }

    /// What the form takes, of a value of any type.
    pub(crate) const fn of<T>(
        _value: core::marker::PhantomData<T>,
    ) -> &'static oxirush_utils::tree::Takes {
        &oxirush_utils::tree::Takes::Plmn
    }

    use crate::common::Plmn;
    use crate::common::readable::invalid_type;
    use crate::common::refusal::Refusal;
    use crate::prelude::*;
    use oxirush_utils::tree::Value;

    pub(crate) fn shown(plmn: &Plmn) -> Value {
        plmn.to_string().into()
    }

    pub(crate) fn read(value: &Value) -> Result<Plmn, Refusal> {
        let text = (value.as_str()).ok_or_else(|| invalid_type(value, "a string"))?;
        let expected = "a PLMN identity of 3 digits, a hyphen and 2 or 3 digits, such as 208-93";
        text.parse().map_err(|_| invalid_type(value, expected))
    }

    pub(crate) fn missing() -> Option<Plmn> {
        None
    }
}

/// An optional PLMN identity, as its text or `null`.
pub(crate) mod plmn_option {
    /// What the form takes, of a member `member` of any type.
    pub(crate) const fn takes_member<S, T>(
        _member: fn(&S) -> &T,
    ) -> &'static oxirush_utils::tree::Takes {
        of(core::marker::PhantomData::<T>)
    }

    /// What the form takes, of a value of any type.
    pub(crate) const fn of<T>(
        _value: core::marker::PhantomData<T>,
    ) -> &'static oxirush_utils::tree::Takes {
        &oxirush_utils::tree::Takes::Plmn
    }

    use crate::common::Plmn;
    use crate::common::refusal::Refusal;
    use oxirush_utils::tree::Value;

    pub(crate) fn shown(plmn: &Option<Plmn>) -> Value {
        plmn.as_ref().map_or(Value::Null, super::plmn::shown)
    }

    pub(crate) fn read(value: &Value) -> Result<Option<Plmn>, Refusal> {
        match value {
            Value::Null => Ok(None),
            value => super::plmn::read(value).map(Some),
        }
    }

    pub(crate) fn missing() -> Option<Option<Plmn>> {
        Some(None)
    }
}

/// A list of PLMN identities, each as its text.
pub(crate) mod plmn_list {
    /// What the form takes, of a member `member` of any type.
    pub(crate) const fn takes_member<S, T>(
        _member: fn(&S) -> &T,
    ) -> &'static oxirush_utils::tree::Takes {
        of(core::marker::PhantomData::<T>)
    }

    /// What the form takes, of a value of any type.
    pub(crate) const fn of<T>(
        _value: core::marker::PhantomData<T>,
    ) -> &'static oxirush_utils::tree::Takes {
        &oxirush_utils::tree::Takes::List(&oxirush_utils::tree::Takes::Plmn)
    }

    use crate::common::Plmn;
    use crate::common::readable::invalid_type;
    use crate::common::refusal::Refusal;
    use crate::prelude::*;
    use oxirush_utils::tree::Value;

    pub(crate) fn shown(plmns: &[Plmn]) -> Value {
        plmns
            .iter()
            .map(super::plmn::shown)
            .collect::<Vec<_>>()
            .into()
    }

    pub(crate) fn read(value: &Value) -> Result<Vec<Plmn>, Refusal> {
        let items = (value.as_array()).ok_or_else(|| invalid_type(value, "a list"))?;
        (items.iter().enumerate())
            .map(|(at, item)| super::plmn::read(item).map_err(|error| error.at(at)))
            .collect()
    }

    pub(crate) fn missing() -> Option<Vec<Plmn>> {
        None
    }
}

/// A tracking area identity of either system, `{"plmn": "208-93", "tac": 1}`.
pub(crate) mod tai {
    /// What the form takes, of a member `member` of any type.
    pub(crate) const fn takes_member<S, T>(
        _member: fn(&S) -> &T,
    ) -> &'static oxirush_utils::tree::Takes {
        of(core::marker::PhantomData::<T>)
    }

    /// What the form takes, of a value of any type.
    pub(crate) const fn of<T>(
        _value: core::marker::PhantomData<T>,
    ) -> &'static oxirush_utils::tree::Takes {
        &oxirush_utils::tree::Takes::Members(
            None,
            &[
                ("plmn", &oxirush_utils::tree::Takes::Plmn),
                ("tac", &oxirush_utils::tree::Takes::Number(u32::MAX as u64)),
            ],
        )
    }

    use crate::common::TaiParts;
    use crate::common::readable::{Members, member, members};
    use crate::common::refusal::Refusal;
    use oxirush_utils::tree::Value;

    pub(crate) fn shown<T: TaiParts>(tai: &T) -> Value {
        let (plmn, tac) = tai.parts();
        let mut shown = Members::new();
        shown.put_shown("plmn", super::plmn::shown(&plmn));
        shown.put("tac", &tac);
        shown.finish()
    }

    pub(crate) fn read<T: TaiParts>(value: &Value) -> Result<T, Refusal> {
        let read = members(value, "TrackingAreaIdentity", &["plmn", "tac"])?;
        let plmn = match read[0] {
            Some(plmn) => super::plmn::read(plmn).map_err(|error| error.at("plmn"))?,
            None => {
                return Err(Refusal::missing(
                    crate::TreeErrorKind::MissingMember,
                    "plmn",
                ));
            }
        };
        let tac: u32 = member(read[1], "tac")?;
        T::of(plmn, tac).map_err(|error| Refusal::of(error, value))
    }

    pub(crate) fn missing<T>() -> Option<T> {
        None
    }
}

/// A list of tracking area identities.
pub(crate) mod tai_list {
    /// What the form takes, of a member `member` of any type.
    pub(crate) const fn takes_member<S, T>(
        _member: fn(&S) -> &T,
    ) -> &'static oxirush_utils::tree::Takes {
        of(core::marker::PhantomData::<T>)
    }

    /// What the form takes, of a value of any type.
    pub(crate) const fn of<T>(
        _value: core::marker::PhantomData<T>,
    ) -> &'static oxirush_utils::tree::Takes {
        &oxirush_utils::tree::Takes::List(&oxirush_utils::tree::Takes::Members(
            None,
            &[
                ("plmn", &oxirush_utils::tree::Takes::Plmn),
                ("tac", &oxirush_utils::tree::Takes::Number(u32::MAX as u64)),
            ],
        ))
    }

    use crate::common::TaiParts;
    use crate::common::readable::invalid_type;
    use crate::common::refusal::Refusal;
    use crate::prelude::*;
    use oxirush_utils::tree::Value;

    pub(crate) fn shown<T: TaiParts>(tais: &[T]) -> Value {
        tais.iter()
            .map(super::tai::shown)
            .collect::<Vec<_>>()
            .into()
    }

    pub(crate) fn read<T: TaiParts>(value: &Value) -> Result<Vec<T>, Refusal> {
        let items = (value.as_array()).ok_or_else(|| invalid_type(value, "a list"))?;
        (items.iter().enumerate())
            .map(|(at, item)| super::tai::read(item).map_err(|error| error.at(at)))
            .collect()
    }

    pub(crate) fn missing<T>() -> Option<Vec<T>> {
        None
    }
}

/// Octets in hexadecimal, also when there are none: a list of no octets
/// would be shown as an empty list.
pub(crate) mod hexadecimal {
    /// What the form takes, of a member `member` of any type.
    pub(crate) const fn takes_member<S, T>(
        _member: fn(&S) -> &T,
    ) -> &'static oxirush_utils::tree::Takes {
        of(core::marker::PhantomData::<T>)
    }

    /// What the form takes, of a value of any type.
    pub(crate) const fn of<T>(
        _value: core::marker::PhantomData<T>,
    ) -> &'static oxirush_utils::tree::Takes {
        &oxirush_utils::tree::Takes::Octets(None)
    }

    use crate::common::readable::Readable;
    use crate::common::refusal::Refusal;
    use crate::prelude::*;
    use oxirush_utils::tree::Value;

    pub(crate) fn shown(octets: &[u8]) -> Value {
        oxirush_utils::tree::hex(octets).into()
    }

    pub(crate) fn read(value: &Value) -> Result<Vec<u8>, Refusal> {
        Vec::<u8>::read(value)
    }

    pub(crate) fn missing() -> Option<Vec<u8>> {
        None
    }
}

/// [`hexadecimal`] for octets that may be absent.
pub(crate) mod hexadecimal_if_any {
    /// What the form takes, of a member `member` of any type.
    pub(crate) const fn takes_member<S, T>(
        _member: fn(&S) -> &T,
    ) -> &'static oxirush_utils::tree::Takes {
        of(core::marker::PhantomData::<T>)
    }

    /// What the form takes, of a value of any type.
    pub(crate) const fn of<T>(
        _value: core::marker::PhantomData<T>,
    ) -> &'static oxirush_utils::tree::Takes {
        &oxirush_utils::tree::Takes::Octets(None)
    }

    use crate::common::readable::Readable;
    use crate::common::refusal::Refusal;
    use crate::prelude::*;
    use oxirush_utils::tree::Value;

    pub(crate) fn shown(octets: &Option<Vec<u8>>) -> Value {
        match octets {
            Some(octets) => super::hexadecimal::shown(octets),
            None => Value::Null,
        }
    }

    pub(crate) fn read(value: &Value) -> Result<Option<Vec<u8>>, Refusal> {
        Option::<Vec<u8>>::read(value)
    }

    pub(crate) fn missing() -> Option<Option<Vec<u8>>> {
        Some(None)
    }
}

/// An IE that a value holds, as the tree of a message shows it: its value
/// where that writes it back, or its octets.
pub(crate) mod tree {
    /// What the form of a member `member` of the IE type `T` takes: what the
    /// value of the IE takes.
    pub(crate) const fn takes_member<S, T: crate::common::message_tree::IeTakes>(
        _member: fn(&S) -> &T,
    ) -> &'static oxirush_utils::tree::Takes {
        T::IE_TAKES
    }

    /// What the value of the IE type `T` takes.
    pub(crate) const fn of<T: crate::common::message_tree::IeTakes>(
        _value: core::marker::PhantomData<T>,
    ) -> &'static oxirush_utils::tree::Takes {
        T::IE_TAKES
    }

    use crate::common::refusal::Refusal;
    use oxirush_utils::tree::Tree;
    use oxirush_utils::tree::Value;

    pub(crate) fn shown<T: Tree>(ie: &T) -> Value {
        ie.to_tree()
    }

    pub(crate) fn read<T: Tree>(value: &Value) -> Result<T, Refusal> {
        Ok(oxirush_utils::tree::from_value(value)?)
    }

    pub(crate) fn missing<T>() -> Option<T> {
        None
    }
}

/// [`tree`] for an IE that may be absent, `null` then.
pub(crate) mod tree_option {
    /// What the form of a member `member` of an IE type `T` that may be
    /// absent takes: what the value of the IE takes.
    pub(crate) const fn takes_member<S, T: crate::common::message_tree::IeTakes>(
        _member: fn(&S) -> &Option<T>,
    ) -> &'static oxirush_utils::tree::Takes {
        T::IE_TAKES
    }

    use crate::common::refusal::Refusal;
    use oxirush_utils::tree::Tree;
    use oxirush_utils::tree::Value;

    pub(crate) fn shown<T: Tree>(ie: &Option<T>) -> Value {
        ie.as_ref().map_or(Value::Null, Tree::to_tree)
    }

    pub(crate) fn read<T: Tree>(value: &Value) -> Result<Option<T>, Refusal> {
        match value {
            Value::Null => Ok(None),
            value => super::tree::read(value).map(Some),
        }
    }

    pub(crate) fn missing<T>() -> Option<Option<T>> {
        Some(None)
    }
}

/// A form of the octets of the value of an IE of the type `$ie` that a
/// value holds: shown as the tree of a message shows that IE, `null` when
/// there are none.
macro_rules! ie_octets {
    ($($form:ident: $ie:ty),+ $(,)?) => {$(
        pub(crate) mod $form {
            use crate::common::refusal::Refusal;
            use crate::prelude::*;

            /// What the form of a member takes: what the value of the IE takes.
            pub(crate) const fn takes_member<S, T>(_member: fn(&S) -> &T) -> &'static oxirush_utils::tree::Takes {
                <$ie as crate::common::message_tree::IeTakes>::IE_TAKES
            }

            use oxirush_utils::tree::Tree;
            use oxirush_utils::tree::Value;

            pub(crate) fn shown(octets: &[u8]) -> Value {
                match octets.is_empty() {
                    true => Value::Null,
                    false => <$ie>::new(octets.to_vec()).to_tree(),
                }
            }

            pub(crate) fn read(value: &Value) -> Result<Vec<u8>, Refusal> {
                match value {
                    Value::Null => Ok(Vec::new()),
                    value => {
                        let ie: $ie = super::tree::read(value)?;
                        Ok(ie.value.to_vec())
                    }
                }
            }

            pub(crate) fn missing() -> Option<Vec<u8>> {
                Some(Vec::new())
            }
        }
    )+};
}

ie_octets!(
    dnn_octets: crate::nas_5gs::Dnn,
    s_nssai_octets: crate::nas_5gs::SNssai,
    tai_list_5gs_octets: crate::nas_5gs::TrackingAreaIdentityList,
    tai_list_eps_octets: crate::nas_eps::TrackingAreaIdentityList,
);

#[cfg(test)]
mod tests {
    use crate::common::Plmn;
    use crate::nas_5gs::GmmCause;
    use oxirush_utils::tree;
    use oxirush_utils::tree::Tree;

    /// Each form shows and reads the values of its type, and gives the value of a member
    /// that is not written.
    #[test]
    fn each_form_gives_its_values() {
        let plmn: Plmn = "208-93".parse().unwrap();
        assert_eq!(super::plmn_option::shown(&Some(plmn)), tree!("208-93"));
        assert_eq!(super::plmn_option::read(&tree!("208-93")), Ok(Some(plmn)));
        assert_eq!(super::plmn_option::read(&tree!(null)), Ok(None));
        assert_eq!(super::plmn_option::missing(), Some(None));
        assert_eq!(super::plmn_list::shown(&[plmn]), tree!(["208-93"]));
        assert_eq!(super::plmn_list::read(&tree!(["208-93"])), Ok(vec![plmn]));
        assert_eq!(super::plmn_list::missing(), None);
        assert_eq!(super::tai_list::missing::<u8>(), None);
        assert_eq!(super::hexadecimal::missing(), None);
        let cause = GmmCause::new(0x16);
        assert_eq!(super::tree::shown(&cause), cause.to_tree());
        assert_eq!(super::tree_option::shown(&Some(cause)), cause.to_tree());
        let read = super::tree_option::read::<GmmCause>(&cause.to_tree());
        assert_eq!(read, Ok(Some(cause)));
        assert_eq!(super::tree_option::missing::<GmmCause>(), Some(None));
    }
}
