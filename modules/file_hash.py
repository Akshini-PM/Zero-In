''''import hashlib
def generate_sha256(file):
    sha256 = hashlib.sha256()
    for chunk in iter(lambda: file.read(4096),b''):
        sha256.update(chunk)
    return sha256.hexdigest()'''


import hashlib
import hmac


# Supported hashing algorithms
SUPPORTED_ALGORITHMS = {
    "SHA-256": "sha256",
    "SHA-512": "sha512",
    "MD5": "md5"
}


def generate_file_hash(file, algorithm="sha256", chunk_size=65536):
    """
    Generate a hash for an uploaded file using the selected algorithm.
    Processes the file in chunks to reduce memory usage.
    """

    if algorithm not in hashlib.algorithms_available:
        raise ValueError("Unsupported hashing algorithm")

    if not isinstance(chunk_size, int) or chunk_size <= 0:
        raise ValueError("Chunk size must be a positive integer")

    hasher = hashlib.new(algorithm)

    # Remember the current file position
    original_position = file.tell()

    try:
        # Start reading from the beginning
        file.seek(0)

        while True:
            chunk = file.read(chunk_size)

            if not chunk:
                break

            hasher.update(chunk)

        return hasher.hexdigest()

    finally:
        # Restore the original file position
        file.seek(original_position)


def compare_hashes(generated_hash, expected_hash):
    """
    Compare two hash strings and return whether they match.
    """

    if not generated_hash or not expected_hash:
        raise ValueError("Both hashes must be provided")

    generated_hash = generated_hash.strip().lower()
    expected_hash = expected_hash.strip().lower()

    if len(generated_hash) != len(expected_hash):
        return False

    return hmac.compare_digest(generated_hash, expected_hash)


def render_file_hash_tool():

    import streamlit as st

    st.header("File Hash Generator")

    st.write(
        "Generate cryptographic hashes and verify file integrity."
    )

    uploaded_file = st.file_uploader(
        "Upload a file",
        type=None
    )

    algorithm_name = st.selectbox(
        "Select Hashing Algorithm",
        list(SUPPORTED_ALGORITHMS.keys())
    )

    if uploaded_file is not None:

        st.info(
            f"File: {uploaded_file.name} | "
            f"Size: {uploaded_file.size:,} bytes"
        )

        if st.button("Generate Hash"):

            try:
                algorithm = SUPPORTED_ALGORITHMS[algorithm_name]

                result = generate_file_hash(
                    uploaded_file,
                    algorithm
                )

                st.success("Hash generated successfully!")

                st.text_input(
                    "Generated Hash",
                    value=result
                )

                st.session_state["generated_hash"] = result

            except (ValueError, OSError) as error:
                st.error(f"Error: {error}")

    st.divider()

    st.subheader("Verify File Integrity")

    generated_hash = st.session_state.get(
        "generated_hash", ""
    )

    expected_hash = st.text_input(
        "Enter the original/reference hash"
    )

    if st.button("Compare Hashes"):

        if not generated_hash:
            st.warning("Generate a file hash first.")

        elif not expected_hash:
            st.warning("Please enter a reference hash.")

        else:
            if compare_hashes(generated_hash, expected_hash):

                st.success("Hashes match! File integrity verified.")

            else:
                st.error("Hashes do not match!")
