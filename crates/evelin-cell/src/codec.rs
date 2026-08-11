// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

use crate::{CellError, Result};
use sha2::{Digest, Sha512};

pub(crate) struct Reader<'a> {
    kind: &'static str,
    bytes: &'a [u8],
    offset: usize,
}

impl core::fmt::Debug for Reader<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Reader")
            .field("kind", &self.kind)
            .field("remaining", &self.bytes.len().saturating_sub(self.offset))
            .finish()
    }
}

impl<'a> Reader<'a> {
    pub(crate) fn new(kind: &'static str, bytes: &'a [u8]) -> Self {
        Self {
            kind,
            bytes,
            offset: 0,
        }
    }

    pub(crate) fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        let end = self
            .offset
            .checked_add(N)
            .ok_or(CellError::UnexpectedEof(self.kind))?;
        let slice = self
            .bytes
            .get(self.offset..end)
            .ok_or(CellError::UnexpectedEof(self.kind))?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        self.offset = end;
        Ok(out)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.fixed::<1>()?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.fixed()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.fixed()?))
    }

    pub(crate) fn text(&mut self, field: &'static str, maximum: usize) -> Result<String> {
        let len = usize::from(self.u16()?);
        if len > maximum {
            return Err(CellError::InvalidIdentifier { field });
        }
        let end = self
            .offset
            .checked_add(len)
            .ok_or(CellError::UnexpectedEof(self.kind))?;
        let slice = self
            .bytes
            .get(self.offset..end)
            .ok_or(CellError::UnexpectedEof(self.kind))?;
        let value = core::str::from_utf8(slice)
            .map_err(|_| CellError::InvalidIdentifier { field })?
            .to_owned();
        self.offset = end;
        Ok(value)
    }

    pub(crate) fn finish(self) -> Result<()> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(CellError::TrailingData(self.kind))
        }
    }
}

pub(crate) fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

pub(crate) fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

pub(crate) fn put_text(out: &mut Vec<u8>, value: &str) {
    let len = u16::try_from(value.len()).expect("identifier bounds validated before encoding");
    put_u16(out, len);
    out.extend_from_slice(value.as_bytes());
}

pub(crate) fn domain_hash(domain: &[u8], payload: &[u8]) -> [u8; 64] {
    let mut hash = Sha512::new();
    hash.update(domain);
    hash.update(
        u64::try_from(payload.len())
            .expect("bounded payload length fits u64")
            .to_be_bytes(),
    );
    hash.update(payload);
    hash.finalize().into()
}
