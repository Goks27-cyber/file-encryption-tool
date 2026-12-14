// Client-side convenience checks. The server re-validates everything.
document.addEventListener("DOMContentLoaded", function () {
  var form = document.getElementById("enc-form");
  if (form) {
    form.addEventListener("submit", function (e) {
      var pw = document.getElementById("password").value;
      var confirm = document.getElementById("confirm_password").value;
      if (confirm && pw !== confirm) {
        e.preventDefault();
        alert("Passwords do not match.");
      }
    });
  }
});
