use std::io::{self, Read, Write};

use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};

pub type XDREndian = BigEndian;
use crate::nfs::nfsstring;

/// Maximum opaque byte payload accepted during XDR deserialization (16 MiB).
pub const MAX_XDR_OPAQUE_LEN: usize = 16 * 1024 * 1024;
/// Maximum u32 array length accepted during XDR deserialization.
pub const MAX_XDR_ARRAY_LEN: usize = 65_536;

/// See https://datatracker.ietf.org/doc/html/rfc1014
#[allow(clippy::upper_case_acronyms)]
pub trait XDR {
    fn serialize<R: Write>(&self, dest: &mut R) -> io::Result<()>;
    fn deserialize<R: Read>(&mut self, src: &mut R) -> io::Result<()>;
}

/// Serializes a basic enumeration. Casts everything as u32 BigEndian.
#[allow(non_camel_case_types)]
#[macro_export]
macro_rules! xdr_enum_serde {
    ($t:ident) => {
        impl XDR for $t {
            #[inline]
            fn serialize<R: Write>(&self, dest: &mut R) -> std::io::Result<()> {
                dest.write_u32::<XDREndian>(*self as u32)
            }
            #[inline]
            fn deserialize<R: Read>(&mut self, src: &mut R) -> std::io::Result<()> {
                let r: u32 = src.read_u32::<XDREndian>()?;
                if let Some(p) = FromPrimitive::from_u32(r) {
                    *self = p;
                } else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("Invalid value for {}", stringify!($t)),
                    ));
                }
                Ok(())
            }
        }
    };
}

/// Serializes a bool as a 4 byte big endian integer (strictly 0 or 1 per RFC 4506).
impl XDR for bool {
    #[inline]
    fn serialize<R: Write>(&self, dest: &mut R) -> io::Result<()> {
        dest.write_u32::<XDREndian>(*self as u32)
    }
    #[inline]
    fn deserialize<R: Read>(&mut self, src: &mut R) -> io::Result<()> {
        match src.read_u32::<XDREndian>()? {
            0 => {
                *self = false;
                Ok(())
            },
            1 => {
                *self = true;
                Ok(())
            },
            v => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Invalid XDR bool value: {v}"),
            )),
        }
    }
}

impl XDR for i32 {
    #[inline]
    fn serialize<R: Write>(&self, dest: &mut R) -> io::Result<()> {
        dest.write_i32::<XDREndian>(*self)
    }
    #[inline]
    fn deserialize<R: Read>(&mut self, src: &mut R) -> io::Result<()> {
        *self = src.read_i32::<XDREndian>()?;
        Ok(())
    }
}

impl XDR for i64 {
    #[inline]
    fn serialize<R: Write>(&self, dest: &mut R) -> io::Result<()> {
        dest.write_i64::<XDREndian>(*self)
    }
    #[inline]
    fn deserialize<R: Read>(&mut self, src: &mut R) -> io::Result<()> {
        *self = src.read_i64::<XDREndian>()?;
        Ok(())
    }
}

impl XDR for u32 {
    #[inline]
    fn serialize<R: Write>(&self, dest: &mut R) -> io::Result<()> {
        dest.write_u32::<XDREndian>(*self)
    }
    #[inline]
    fn deserialize<R: Read>(&mut self, src: &mut R) -> io::Result<()> {
        *self = src.read_u32::<XDREndian>()?;
        Ok(())
    }
}

impl XDR for u64 {
    #[inline]
    fn serialize<R: Write>(&self, dest: &mut R) -> io::Result<()> {
        dest.write_u64::<XDREndian>(*self)
    }
    #[inline]
    fn deserialize<R: Read>(&mut self, src: &mut R) -> io::Result<()> {
        *self = src.read_u64::<XDREndian>()?;
        Ok(())
    }
}

impl<const N: usize> XDR for [u8; N] {
    #[inline]
    fn serialize<R: Write>(&self, dest: &mut R) -> io::Result<()> {
        dest.write_all(self)?;
        let pad = (4 - (N & 3)) & 3;
        if pad > 0 {
            const ZEROS: [u8; 4] = [0; 4];
            dest.write_all(&ZEROS[..pad])?;
        }
        Ok(())
    }
    #[inline]
    fn deserialize<R: Read>(&mut self, src: &mut R) -> io::Result<()> {
        src.read_exact(self)?;
        let pad = (4 - (N & 3)) & 3;
        if pad > 0 {
            let mut zeros = [0u8; 4];
            src.read_exact(&mut zeros[..pad])?;
            if zeros[..pad].iter().any(|&b| b != 0) {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "Non-zero XDR fixed opaque padding"));
            }
        }
        Ok(())
    }
}

impl XDR for Vec<u8> {
    #[inline]
    fn serialize<R: Write>(&self, dest: &mut R) -> io::Result<()> {
        if self.len() > u32::MAX as usize {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "XDR opaque exceeds u32::MAX"));
        }
        let length = self.len() as u32;
        length.serialize(dest)?;
        dest.write_all(self)?;
        let pad = ((4 - (length & 3)) & 3) as usize;
        if pad > 0 {
            const ZEROS: [u8; 4] = [0; 4];
            dest.write_all(&ZEROS[..pad])?;
        }
        Ok(())
    }

    #[inline]
    fn deserialize<R: Read>(&mut self, src: &mut R) -> io::Result<()> {
        let mut length: u32 = 0;
        length.deserialize(src)?;
        let len = length as usize;
        if len > MAX_XDR_OPAQUE_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("XDR opaque length {len} exceeds maximum {MAX_XDR_OPAQUE_LEN}"),
            ));
        }
        self.clear();
        self.try_reserve_exact(len)
            .map_err(|_| io::Error::new(io::ErrorKind::OutOfMemory, "XDR opaque allocation failed"))?;
        self.resize(len, 0);
        src.read_exact(self)?;
        let pad = ((4 - (length & 3)) & 3) as usize;
        if pad > 0 {
            let mut zeros = [0u8; 4];
            src.read_exact(&mut zeros[..pad])?;
            if zeros[..pad].iter().any(|&b| b != 0) {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "Non-zero XDR opaque padding"));
            }
        }
        Ok(())
    }
}

impl XDR for nfsstring {
    #[inline]
    fn serialize<R: Write>(&self, dest: &mut R) -> io::Result<()> {
        self.0.serialize(dest)
    }
    #[inline]
    fn deserialize<R: Read>(&mut self, src: &mut R) -> io::Result<()> {
        self.0.deserialize(src)
    }
}

impl XDR for Vec<u32> {
    #[inline]
    fn serialize<R: Write>(&self, dest: &mut R) -> io::Result<()> {
        if self.len() > u32::MAX as usize {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "XDR array exceeds u32::MAX"));
        }
        let length = self.len() as u32;
        length.serialize(dest)?;
        for i in self {
            i.serialize(dest)?;
        }
        Ok(())
    }

    #[inline]
    fn deserialize<R: Read>(&mut self, src: &mut R) -> io::Result<()> {
        let mut length: u32 = 0;
        length.deserialize(src)?;
        let len = length as usize;
        if len > MAX_XDR_ARRAY_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("XDR array length {len} exceeds maximum {MAX_XDR_ARRAY_LEN}"),
            ));
        }
        self.clear();
        self.try_reserve_exact(len)
            .map_err(|_| io::Error::new(io::ErrorKind::OutOfMemory, "XDR array allocation failed"))?;
        self.resize(len, 0);
        for i in self {
            i.deserialize(src)?;
        }
        Ok(())
    }
}

#[allow(non_camel_case_types)]
#[macro_export]
macro_rules! xdr_struct {
    (
        $t:ident,
        $($element:ident),*
    ) => {
        impl XDR for $t {
            #[inline]
            fn serialize<R: Write>(&self, dest: &mut R) -> std::io::Result<()> {
                $(self.$element.serialize(dest)?;)*
                Ok(())
            }
            #[inline]
            fn deserialize<R: Read>(&mut self, src: &mut R) -> std::io::Result<()> {
                $(self.$element.deserialize(src)?;)*
                Ok(())
            }
        }
    };
}

#[allow(non_camel_case_types)]
#[macro_export]
macro_rules! xdr_bool_union {
    (
        $t:ident, $enumcase:ident, $enumtype:ty
    ) => {
        impl XDR for $t {
            #[inline]
            fn serialize<R: Write>(&self, dest: &mut R) -> std::io::Result<()> {
                match self {
                    $t::Void => {
                        false.serialize(dest)?;
                    },
                    $t::$enumcase(v) => {
                        true.serialize(dest)?;
                        v.serialize(dest)?;
                    },
                }
                Ok(())
            }
            #[inline]
            fn deserialize<R: Read>(&mut self, src: &mut R) -> std::io::Result<()> {
                let mut c: bool = false;
                c.deserialize(src)?;
                if !c {
                    *self = $t::Void;
                } else {
                    let mut r = <$enumtype>::default();
                    r.deserialize(src)?;
                    *self = $t::$enumcase(r);
                }
                Ok(())
            }
        }
    };
}

pub(crate) use xdr_bool_union;
pub(crate) use xdr_enum_serde;
pub(crate) use xdr_struct;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_xdr_rejects_oversized_opaque_and_array() {
        let mut buf = Vec::new();
        0xFFFF_FFFFu32.serialize(&mut buf).unwrap();
        let mut out_bytes = Vec::<u8>::new();
        assert!(out_bytes.deserialize(&mut Cursor::new(&buf)).is_err());
        let mut out_u32 = Vec::<u32>::new();
        assert!(out_u32.deserialize(&mut Cursor::new(&buf)).is_err());
    }

    #[test]
    fn test_xdr_bool_strict() {
        let mut buf = Vec::new();
        2u32.serialize(&mut buf).unwrap();
        let mut b = false;
        assert!(b.deserialize(&mut Cursor::new(&buf)).is_err());
    }
}
