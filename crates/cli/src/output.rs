//! Output of the command line programs.

use std::{fmt, io};

/// Write `text`. A reader that closed the pipe has all it wanted, so that ends
/// the output without an error, as with other command line tools.
pub fn emit(mut to: impl io::Write, text: fmt::Arguments<'_>) -> io::Result<()> {
    closed_pipe_is_done(to.write_fmt(text).and_then(|()| to.flush()))
}

/// `written`, with a closed pipe read as success.
pub fn closed_pipe_is_done(written: io::Result<()>) -> io::Result<()> {
    match written {
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        other => other,
    }
}
