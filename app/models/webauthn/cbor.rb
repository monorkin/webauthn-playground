class Webauthn::Cbor
  class DecodeError < StandardError; end

  def self.decode(bytes)
    new(bytes.is_a?(String) ? bytes.bytes : bytes).decode
  end

  def initialize(bytes)
    @bytes = bytes
    @position = 0
  end

  def decode
    major_type = peek >> 5
    additional_info = peek & 0x1f

    case major_type
    when 0 then decode_unsigned_integer
    when 1 then decode_negative_integer
    when 2 then decode_byte_string
    when 3 then decode_text_string
    when 4 then decode_array
    when 5 then decode_map
    when 7 then decode_simple_or_float
    else raise DecodeError, "Unknown major type: #{major_type}"
    end
  end

  private
    def peek
      @bytes[@position]
    end

    def read_byte
      byte = @bytes[@position]
      @position += 1
      byte
    end

    def read_bytes(count)
      bytes = @bytes[@position, count]
      @position += count
      bytes
    end

    def read_argument
      additional_info = read_byte & 0x1f

      case additional_info
      when 0..23 then additional_info
      when 24 then read_byte
      when 25 then read_bytes(2).pack("C*").unpack1("n")
      when 26 then read_bytes(4).pack("C*").unpack1("N")
      when 27 then read_bytes(8).pack("C*").unpack1("Q>")
      else raise DecodeError, "Invalid additional info: #{additional_info}"
      end
    end

    def decode_unsigned_integer
      read_argument
    end

    def decode_negative_integer
      -1 - read_argument
    end

    def decode_byte_string
      length = read_argument
      read_bytes(length).pack("C*")
    end

    def decode_text_string
      length = read_argument
      read_bytes(length).pack("C*").force_encoding("UTF-8")
    end

    def decode_array
      length = read_argument
      Array.new(length) { decode }
    end

    def decode_map
      length = read_argument
      hash = {}
      length.times do
        key = decode
        value = decode
        hash[key] = value
      end
      hash
    end

    def decode_simple_or_float
      additional_info = read_byte & 0x1f

      case additional_info
      when 20 then false
      when 21 then true
      when 22 then nil
      else raise DecodeError, "Unsupported simple value: #{additional_info}"
      end
    end
end
