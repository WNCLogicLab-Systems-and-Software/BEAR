use std::io::{self, Read, Write};

use super::protocol::{MAX_REQUEST_FRAME_BYTES, MAX_RESPONSE_FRAME_BYTES};

#[derive(Debug)]
pub enum SurfaceFrameError {
    Io(io::Error),
    Empty,
    TooLarge,
    Truncated,
}

pub fn read_request_frame<R: Read>(reader: &mut R) -> Result<Vec<u8>, SurfaceFrameError> {
    let mut frame = Vec::with_capacity(MAX_REQUEST_FRAME_BYTES.min(1024));
    let mut byte = [0; 1];

    loop {
        match reader.read(&mut byte).map_err(SurfaceFrameError::Io)? {
            0 => return Err(SurfaceFrameError::Truncated),
            1 if byte[0] == b'\n' => {
                if frame.is_empty() {
                    return Err(SurfaceFrameError::Empty);
                }
                return Ok(frame);
            }
            1 => {
                if frame.len() >= MAX_REQUEST_FRAME_BYTES {
                    return Err(SurfaceFrameError::TooLarge);
                }
                frame.push(byte[0]);
            }
            _ => unreachable!("a one-byte buffer cannot produce more than one byte"),
        }
    }
}

pub fn write_response_frame<W: Write>(
    writer: &mut W,
    encoded_response: &[u8],
) -> Result<(), SurfaceFrameError> {
    if encoded_response.len() > MAX_RESPONSE_FRAME_BYTES {
        return Err(SurfaceFrameError::TooLarge);
    }
    if !encoded_response.ends_with(b"\n") {
        return Err(SurfaceFrameError::Truncated);
    }
    if encoded_response[..encoded_response.len() - 1].contains(&b'\n') {
        return Err(SurfaceFrameError::Truncated);
    }

    writer
        .write_all(encoded_response)
        .map_err(SurfaceFrameError::Io)
}
