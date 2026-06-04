// Copyright 2015 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <brotli/decode.h>
#include <brotli/encode.h>

#define kBufferSize 1024

static void TryRoundTrip(const uint8_t* compressed, size_t compressed_size,
                         const uint8_t* expected, size_t expected_size,
                         uint32_t decode_large,
                         BrotliSharedDictionaryType dict_type,
                         const uint8_t* dict_data, size_t dict_size) {
  BrotliDecoderState* state = BrotliDecoderCreateInstance(0, 0, 0);
  if (!state) {
    return;
  }

  BrotliDecoderSetParameter(state, BROTLI_DECODER_PARAM_LARGE_WINDOW,
                            decode_large);
  if (dict_size > 0) {
    BrotliDecoderAttachDictionary(state, dict_type, dict_size, dict_data);
  }

  size_t available_in = compressed_size;
  const uint8_t* next_in = compressed;
  size_t remaining_expected = expected_size;
  const uint8_t* expected_ptr = expected;
  uint8_t out[kBufferSize];
  size_t total_out = 0;

  for (;;) {
    if (remaining_expected == 0) {
      break;
    }
    size_t available_out = (remaining_expected < kBufferSize) ? remaining_expected : kBufferSize;
    uint8_t* next_out = out;
    BrotliDecoderResult result = BrotliDecoderDecompressStream(
        state, &available_in, &next_in, &available_out, &next_out, &total_out);
    size_t produced = (size_t)(next_out - out);
    if (produced > remaining_expected) {
      break;
    }
    if (produced > 0) {
      if (memcmp(expected_ptr, out, produced) != 0) {
        break;
      }
      expected_ptr += produced;
      remaining_expected -= produced;
    }
    if (result == BROTLI_DECODER_RESULT_SUCCESS ||
        result == BROTLI_DECODER_RESULT_ERROR) {
      break;
    }
  }

  BrotliDecoderDestroyInstance(state);
}

// Entry point for LibFuzzer.
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 6) {
    return 0;
  }
  size_t addend = data[0] & 7;
  BrotliSharedDictionaryType dict_type = (data[0] & 8) ? BROTLI_SHARED_DICTIONARY_SERIALIZED : BROTLI_SHARED_DICTIONARY_RAW;
  int dict_quality = data[0] >> 4;
  data++;
  size--;
  uint32_t enc_mode = data[0] & 3;
  uint32_t enc_quality = (data[0] >> 2) & 0xF;
  uint32_t enc_disable = (data[0] & 0x40) ? 1 : 0;
  uint32_t enc_large = (data[0] & 0x80) ? 1 : 0;
  data++;
  size--;
  uint32_t enc_lgwin = BROTLI_MIN_WINDOW_BITS + (data[0] & 0xF);
  uint32_t enc_lgblock = BROTLI_MIN_INPUT_BLOCK_BITS + (data[0] >> 4);
  data++;
  size--;
  uint32_t enc_npostfix = (data[0] & 0x7);
  uint32_t enc_ndirect = (data[0] >> 4) << enc_npostfix;
  data++;
  size--;
  uint16_t dict_size = (uint16_t)((((uint16_t)data[0]) << 8)) | ((uint16_t) data[1]);
  const uint8_t* dict_data = data;
  size-=2;
  data+=2;
  if (size < dict_size) {
    dict_size = 0;
  }
  size-=dict_size;
  data+=dict_size;

  const uint8_t* next_in = data;
  if (addend == 0)
    addend = size;

  uint8_t buffer[kBufferSize];
  /* The biggest "magic number" in brotli is 16MiB - 16, so no need to check
     the cases with much longer output. */
  const size_t total_out_limit = (addend == 0) ? (1 << 26) : (1 << 24);
  size_t total_out = 0;
  const size_t roundtrip_limit = 1 << 22;
  size_t compressed_size = 0;
  uint8_t* compressed_data = (uint8_t*)malloc(roundtrip_limit);
  int can_roundtrip = (compressed_data != NULL);
  BrotliEncoderPreparedDictionary *dict = NULL;
  if (dict_size > 0) {
    dict = BrotliEncoderPrepareDictionary(dict_type, dict_size, dict_data, dict_quality, NULL, NULL, NULL);
  }
  BrotliEncoderState* state = BrotliEncoderCreateInstance(0, 0, 0);
  if (!state) {
    if (dict) {
      BrotliEncoderDestroyPreparedDictionary(dict);
    }
    free(compressed_data);
    return 0;
  }
  if (dict) {
    BrotliEncoderAttachPreparedDictionary(state, dict);
  }
  BrotliEncoderSetParameter(state, BROTLI_PARAM_MODE, enc_mode);
  BrotliEncoderSetParameter(state, BROTLI_PARAM_QUALITY, enc_quality);
  BrotliEncoderSetParameter(state, BROTLI_PARAM_LGWIN, enc_lgwin);
  BrotliEncoderSetParameter(state, BROTLI_PARAM_LGBLOCK, enc_lgblock);
  BrotliEncoderSetParameter(state, BROTLI_PARAM_DISABLE_LITERAL_CONTEXT_MODELING, enc_disable);
  BrotliEncoderSetParameter(state, BROTLI_PARAM_LARGE_WINDOW, enc_large);
  BrotliEncoderSetParameter(state, BROTLI_PARAM_NPOSTFIX, enc_npostfix);
  BrotliEncoderSetParameter(state, BROTLI_PARAM_NDIRECT, enc_ndirect);

  /* Test both fast (addend == size) and slow (addend <= 7) decoding paths. */
  for (size_t i = 0; i < size;) {
    size_t next_i = i + addend;
    if (next_i > size)
      next_i = size;
    size_t avail_in = next_i - i;
    i = next_i;
    BrotliEncoderOperation op = (next_i == size) ? BROTLI_OPERATION_FINISH : BROTLI_OPERATION_PROCESS;
    while (avail_in > 0 || BrotliEncoderHasMoreOutput(state)) {
      size_t avail_out = kBufferSize;
      uint8_t* next_out = buffer;
      if (!BrotliEncoderCompressStream(state, op, &avail_in, &next_in,
                                       &avail_out, &next_out, &total_out)) {
        i = size;
        break;
      }
      size_t produced = (size_t)(next_out - buffer);
      if (can_roundtrip && produced > 0) {
        if (compressed_size + produced <= roundtrip_limit) {
          memcpy(compressed_data + compressed_size, buffer, produced);
          compressed_size += produced;
        } else {
          can_roundtrip = 0;
        }
      }
      if (total_out > total_out_limit) {
        i = size;
        break;
      }
      op = BROTLI_OPERATION_PROCESS;
      if (avail_in == 0 && !BrotliEncoderHasMoreOutput(state)) {
        break;
      }
    }
  }

  if (can_roundtrip && total_out <= total_out_limit) {
    TryRoundTrip(compressed_data, compressed_size, data, size, enc_large,
                 dict_type, dict_data, dict_size);
  }

  free(compressed_data);

  if (dict) {
    BrotliEncoderDestroyPreparedDictionary(dict);
  }
  BrotliEncoderDestroyInstance(state);
  return 0;
}
