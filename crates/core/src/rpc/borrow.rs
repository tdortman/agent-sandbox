//! Deserializers that borrow text and paths from the input line.
//!
//! The derived `Cow` impls copy everything but a plain `Cow<str>` field. Text
//! with JSON escapes has no verbatim form in the line and is still copied.

use std::{
    borrow::Cow,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Deserializer};

#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Text<'a>(#[serde(borrow)] pub(super) Cow<'a, str>);

fn into_path(text: Text<'_>) -> Cow<'_, Path> {
    match text.0 {
        Cow::Borrowed(text) => Cow::Borrowed(Path::new(text)),
        Cow::Owned(text) => Cow::Owned(PathBuf::from(text)),
    }
}

pub(super) fn optional_text<'de: 'a, 'a, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Cow<'a, str>>, D::Error> {
    Ok(Option::<Text<'a>>::deserialize(deserializer)?.map(|text| text.0))
}

pub(super) fn path<'de: 'a, 'a, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Cow<'a, Path>, D::Error> {
    Text::deserialize(deserializer).map(into_path)
}

pub(super) fn optional_path<'de: 'a, 'a, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Cow<'a, Path>>, D::Error> {
    Ok(Option::<Text<'a>>::deserialize(deserializer)?.map(into_path))
}
