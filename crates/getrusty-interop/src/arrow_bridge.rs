//! Bounded Apache Arrow IPC stream encoding/decoding for polyglot
//! columnar and embedding interchange (Python/Polars/C++/Go/Java).
//!
//! Quota honesty: the encoded-stream byte cap is checked before
//! decoding and while encoding. Row/column/cell caps can only be
//! checked as batches materialise during decode, so a hostile
//! stream's transient memory is bounded by the byte cap (plus
//! Arrow's own expansion), not by the row cap alone. Keep
//! `max_stream_bytes` sized for the memory you can actually spare.

use std::io::{self, Cursor, Write};

use arrow_array::RecordBatch;
use arrow_ipc::reader::StreamReader;
use arrow_ipc::writer::StreamWriter;
use arrow_schema::SchemaRef;
use getrusty_core::{ErrorKind, Result, RustyError, TaintSource, Untrusted};

/// Defensive limits for Arrow IPC encode/decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArrowLimits {
    /// Maximum encoded stream length in bytes (both directions).
    pub max_stream_bytes: usize,
    /// Maximum number of record batches in one stream.
    pub max_batches: usize,
    /// Maximum columns in the stream schema.
    pub max_columns: usize,
    /// Maximum total rows across all decoded batches.
    pub max_total_rows: usize,
    /// Maximum total cells (rows × columns, summed over batches).
    pub max_total_cells: usize,
}

impl Default for ArrowLimits {
    fn default() -> Self {
        Self {
            max_stream_bytes: 64 * 1024 * 1024, // 64 MiB
            max_batches: 1024,
            max_columns: 1024,
            max_total_rows: 1_000_000,
            max_total_cells: 16_000_000,
        }
    }
}

/// A `Write` sink that fails once more than `max` bytes have been
/// written, so encoding cannot buffer an unbounded stream before
/// the size check.
struct LimitedWriter {
    buffer: Vec<u8>,
    max: usize,
}

impl Write for LimitedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.buffer.len().saturating_add(bytes.len()) > self.max {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "arrow stream exceeds max_stream_bytes",
            ));
        }
        self.buffer.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Serializes `batches` under `schema` into an Arrow IPC stream.
///
/// Every batch must match `schema` exactly; a mismatch is an
/// [`ErrorKind::InvalidInput`], not a silent coercion. Output size
/// is capped *while writing* via a limited sink.
///
/// # Errors
/// [`ErrorKind::InvalidInput`] on schema mismatch or too many
/// columns/batches; [`ErrorKind::ResourceExhausted`] if the encoded
/// stream would exceed `limits.max_stream_bytes`;
/// [`ErrorKind::Internal`] on Arrow encoding failure.
pub fn encode_arrow_stream(
    schema: &SchemaRef,
    batches: &[RecordBatch],
    limits: ArrowLimits,
) -> Result<Vec<u8>> {
    if schema.fields().len() > limits.max_columns {
        return Err(RustyError::new(
            ErrorKind::InvalidInput,
            format!(
                "arrow schema has {} columns, exceeding max_columns {}",
                schema.fields().len(),
                limits.max_columns
            ),
        ));
    }
    if batches.len() > limits.max_batches {
        return Err(RustyError::new(
            ErrorKind::InvalidInput,
            format!(
                "{} batches exceeds max_batches {}",
                batches.len(),
                limits.max_batches
            ),
        ));
    }
    for batch in batches {
        if batch.schema().as_ref() != schema.as_ref() {
            return Err(RustyError::new(
                ErrorKind::InvalidInput,
                "record batch schema does not match the stream schema",
            ));
        }
    }

    let sink = LimitedWriter {
        buffer: Vec::new(),
        max: limits.max_stream_bytes,
    };
    // try_new writes the stream header immediately, so its errors
    // go through the same limit classification as batch writes.
    let mut writer =
        StreamWriter::try_new(sink, schema).map_err(|err| classify_write_error(&err, limits))?;
    for batch in batches {
        writer
            .write(batch)
            .map_err(|err| classify_write_error(&err, limits))?;
    }
    writer
        .finish()
        .map_err(|err| classify_write_error(&err, limits))?;
    let sink = writer.into_inner().map_err(|err| {
        RustyError::new(
            ErrorKind::Internal,
            format!("failed to finalise Arrow IPC stream: {err}"),
        )
        .with_source(err)
    })?;
    Ok(sink.buffer)
}

fn classify_write_error(err: &arrow_schema::ArrowError, limits: ArrowLimits) -> RustyError {
    let text = err.to_string();
    if text.contains("max_stream_bytes") {
        RustyError::new(
            ErrorKind::ResourceExhausted,
            format!(
                "Arrow IPC stream exceeds max_stream_bytes {}",
                limits.max_stream_bytes
            ),
        )
    } else {
        RustyError::new(
            ErrorKind::Internal,
            format!("failed to write Arrow RecordBatch: {err}"),
        )
    }
}

/// Decodes an Arrow IPC stream under strict quotas, returning
/// [`Untrusted<Vec<RecordBatch>>`] with foreign provenance.
///
/// # Errors
/// [`ErrorKind::ResourceExhausted`] on any quota breach;
/// [`ErrorKind::ValidationFailed`] on a malformed stream.
pub fn decode_arrow_stream(
    bytes: &[u8],
    source_runtime: impl Into<String>,
    limits: ArrowLimits,
) -> Result<Untrusted<Vec<RecordBatch>>> {
    if bytes.len() > limits.max_stream_bytes {
        return Err(RustyError::new(
            ErrorKind::ResourceExhausted,
            format!(
                "Arrow IPC stream size {} exceeds limit {}",
                bytes.len(),
                limits.max_stream_bytes
            ),
        ));
    }

    let cursor = Cursor::new(bytes);
    let reader = StreamReader::try_new(cursor, None).map_err(|err| {
        RustyError::new(
            ErrorKind::ValidationFailed,
            format!("invalid Arrow IPC stream header: {err}"),
        )
        .with_source(err)
    })?;

    let columns = reader.schema().fields().len();
    if columns > limits.max_columns {
        return Err(RustyError::new(
            ErrorKind::ResourceExhausted,
            format!(
                "Arrow IPC schema has {columns} columns, exceeding max_columns {}",
                limits.max_columns
            ),
        ));
    }

    let mut batches = Vec::new();
    let mut total_rows: usize = 0;
    let mut total_cells: usize = 0;
    for batch_result in reader {
        if batches.len() >= limits.max_batches {
            return Err(RustyError::new(
                ErrorKind::ResourceExhausted,
                format!(
                    "Arrow IPC stream exceeds max_batches {}",
                    limits.max_batches
                ),
            ));
        }
        let batch = batch_result.map_err(|err| {
            RustyError::new(
                ErrorKind::ValidationFailed,
                format!("corrupted Arrow RecordBatch in stream: {err}"),
            )
            .with_source(err)
        })?;
        total_rows = total_rows.saturating_add(batch.num_rows());
        if total_rows > limits.max_total_rows {
            return Err(RustyError::new(
                ErrorKind::ResourceExhausted,
                format!(
                    "Arrow IPC stream row count {total_rows} exceeds max_total_rows {}",
                    limits.max_total_rows
                ),
            ));
        }
        total_cells = total_cells.saturating_add(batch.num_rows().saturating_mul(columns));
        if total_cells > limits.max_total_cells {
            return Err(RustyError::new(
                ErrorKind::ResourceExhausted,
                format!(
                    "Arrow IPC stream cell count {total_cells} exceeds max_total_cells {}",
                    limits.max_total_cells
                ),
            ));
        }
        batches.push(batch);
    }

    Ok(Untrusted::new(
        batches,
        TaintSource::ForeignBoundary {
            runtime: source_runtime.into(),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arrow_array::{Float32Array, Int64Array, RecordBatch};
    use arrow_schema::{DataType, Field, Schema};
    use std::sync::Arc;

    fn sample_batch() -> Result<(SchemaRef, RecordBatch)> {
        let schema = Arc::new(Schema::new(vec![
            Field::new("id", DataType::Int64, false),
            Field::new("score", DataType::Float32, false),
        ]));
        let batch = RecordBatch::try_new(
            Arc::clone(&schema),
            vec![
                Arc::new(Int64Array::from(vec![1, 2, 3])),
                Arc::new(Float32Array::from(vec![0.5, 1.5, 2.5])),
            ],
        )
        .map_err(|err| RustyError::new(ErrorKind::Internal, err.to_string()))?;
        Ok((schema, batch))
    }

    #[test]
    fn roundtrips_record_batch_stream() -> Result<()> {
        let (schema, batch) = sample_batch()?;
        let bytes = encode_arrow_stream(&schema, &[batch], ArrowLimits::default())?;
        let decoded = decode_arrow_stream(&bytes, "python-worker", ArrowLimits::default())?;
        let validated = decoded.validate_with(|batches| -> core::result::Result<_, &str> {
            if batches.len() == 1 && batches[0].num_rows() == 3 {
                Ok(batches)
            } else {
                Err("unexpected shape")
            }
        })?;
        assert_eq!(validated.get()[0].num_columns(), 2);
        Ok(())
    }

    #[test]
    fn rejects_malformed_and_oversized_streams() -> Result<()> {
        // Garbage bytes.
        assert!(decode_arrow_stream(b"not arrow at all", "t", ArrowLimits::default()).is_err());
        // Empty input.
        assert!(decode_arrow_stream(&[], "t", ArrowLimits::default()).is_err());

        let (schema, batch) = sample_batch()?;
        let bytes = encode_arrow_stream(&schema, &[batch], ArrowLimits::default())?;

        // Row quota below the actual row count.
        let tight_rows = ArrowLimits {
            max_total_rows: 2,
            ..ArrowLimits::default()
        };
        let result = decode_arrow_stream(&bytes, "t", tight_rows);
        assert!(result.is_err());
        if let Err(err) = result {
            assert_eq!(err.kind(), ErrorKind::ResourceExhausted);
        }

        // Stream byte cap enforced on decode and encode.
        let tight_bytes = ArrowLimits {
            max_stream_bytes: 16,
            ..ArrowLimits::default()
        };
        assert!(decode_arrow_stream(&bytes, "t", tight_bytes).is_err());
        let (schema, batch) = sample_batch()?;
        let encode_result = encode_arrow_stream(&schema, &[batch], tight_bytes);
        assert!(encode_result.is_err());
        if let Err(err) = encode_result {
            assert_eq!(err.kind(), ErrorKind::ResourceExhausted);
        }
        Ok(())
    }

    #[test]
    fn rejects_schema_mismatch_on_encode() -> Result<()> {
        let (_schema, batch) = sample_batch()?;
        let other_schema = Arc::new(Schema::new(vec![Field::new(
            "different",
            DataType::Utf8,
            false,
        )]));
        let result = encode_arrow_stream(&other_schema, &[batch], ArrowLimits::default());
        assert!(result.is_err());
        if let Err(err) = result {
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
        Ok(())
    }
}
