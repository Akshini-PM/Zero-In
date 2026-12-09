'''import base64

def base64_encode(text):
    encoded=base64.b64encode(text.encode('utf-8'))
    return encoded.decode('utf-8')
def base64_decode(text):
    decoded=base64.b64decode(text,validate=True)
    return decoded.decode('utf-8')'''


import base64

# -------------------------------
# ENCODING FUNCTIONS
# -------------------------------

def encode_text(text, method):

    data = text.encode("utf-8")

    if method == "Base64":
        return base64.b64encode(data).decode("utf-8")

    elif method == "Hexadecimal":
        return data.hex()

    elif method == "Binary":
        return " ".join(format(byte, "08b") for byte in data)

    else:
        raise ValueError("Unsupported encoding method")


# -------------------------------
# DECODING FUNCTIONS
# -------------------------------

def decode_text(encoded_text, method):

    if method == "Base64":
        decoded = base64.b64decode(
            encoded_text.strip(),
            validate=True
        )

    elif method == "Hexadecimal":
        decoded = bytes.fromhex(encoded_text)

    elif method == "Binary":
        binary = "".join(encoded_text.split())

        if not binary or any(bit not in "01" for bit in binary):
            raise ValueError("Invalid binary input")

        if len(binary) % 8 != 0:
            raise ValueError("Binary input must contain complete 8-bit groups")

        decoded = bytes(
            int(binary[i:i+8], 2)
            for i in range(0, len(binary), 8)
        )

    else:
        raise ValueError("Unsupported encoding method")

    return decoded.decode("utf-8")


# -------------------------------
# STREAMLIT INTERFACE
# -------------------------------

def render_encoding_tool():

    import streamlit as st

    st.header("Encoding & Decoding Tools")

    method = st.selectbox(
        "Select Encoding Method",
        ["Base64", "Hexadecimal", "Binary"]
    )

    operation = st.radio(
        "Choose Operation",
        ["Encode", "Decode"],
        horizontal=True
    )

    user_input = st.text_area(
        "Enter your text",
        placeholder="Type or paste your text here..."
    )

    if st.button("Process"):

        if not user_input:
            st.warning("Please enter some text.")

        else:
            try:

                if operation == "Encode":
                    result = encode_text(user_input, method)

                else:
                    result = decode_text(user_input, method)

                st.success("Operation completed successfully!")

                st.subheader("Result")
                st.text_area(
                    "Output",
                    value=result,
                    height=150
                )

            except (ValueError, UnicodeDecodeError) as error:
                st.error(f"Invalid input: {error}")

            except Exception as error:
                st.error(f"Something went wrong: {error}")
